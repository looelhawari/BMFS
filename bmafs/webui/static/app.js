/* ============================================================
 * BMAFS demo console — vanilla JS
 *
 * Architecture:
 *   CONFIG  — constants
 *   STATE   — mutable runtime state
 *   Util    — pure helpers
 *   Api     — HTTP wrapper around FastAPI backend
 *   Hero, Architecture, Simulator, Scenarios, Theory  — sections
 *   Keyboard, Persistence, Help  — cross-cutting
 *
 * Backend is on the same origin. If the WS handshake fails or any
 * REST call rejects, the simulator falls back to a synthetic demo
 * stream so the UI is never dead during dev.
 * ============================================================ */

'use strict';

/* ---------------- CONFIG ---------------- */
const CONFIG = {
  wsUrl:        '/ws/audit',
  apiBase:      '/api',
  agents:       ['A0', 'A1', 'A2', 'A3', 'A4'],
  ringRadius:   140,           // px in viewBox units (sim canvas)
  heroRadius:   110,
  agentRadius:  32,
  replicaPoll:  2000,
  arrowFade:    300,
  mockOnFail:   true,          // synthesize fake messages if WS dies
  storageKeys: {
    scenario:      'bmafs.scenario',
    latency:       'bmafs.latency',
    speed:         'bmafs.speed',
    section:       'bmafs.section',
    narrationGap:  'bmafs.narrationGap',
    narrationOn:   'bmafs.narrationOn',
  },
};

/* Static metadata — mirrors the playbook & spec. Backend
   /api/cluster will overlay live status fields onto this. */
const AGENT_META = {
  A0: {
    role: 'Memory analyst',
    llm:  'gpt-oss-120b',
    concern: 'Volatility-flavored memory dump triage',
    icon: '⚙',
    primitives: ['RSM', 'Broadcasting', 'Message ordering'],
    promptSnippet: `# A0 system prompt (truncated)
You are a Volatility-style memory forensics analyst.
Given a memory_dump artifact, identify processes, injected
DLLs, suspicious credential access patterns. Reply ONLY in JSON:
{ "threat": str, "confidence": float, "iocs": [str] }`,
    sampleVerdict: `{
  "threat":     "Mimikatz / sekurlsa::logonpasswords",
  "confidence": 0.91,
  "iocs":       ["lsass.exe access", "ttp:T1003.001"]
}`,
  },
  A1: {
    role: 'Network analyst',
    llm:  'gpt-oss-20b',
    concern: 'PCAP / netflow indicator extraction',
    icon: '✵',
    primitives: ['Broadcasting', 'Message ordering'],
    promptSnippet: `# A1 system prompt (truncated)
Inspect the PCAP / netflow summary and call out C2 patterns,
beacon jitter, abnormal SNI. JSON only.`,
    sampleVerdict: `{
  "threat":     "Cobalt Strike beacon",
  "confidence": 0.84,
  "iocs":       ["443/tcp jitter=±20%", "ttp:T1071.001"]
}`,
  },
  A2: {
    role: 'File analyst',
    llm:  'llama-4-scout',
    concern: 'Hashes, magic bytes, packers',
    icon: '⧉',
    primitives: ['RSM', 'Broadcasting'],
    promptSnippet: `# A2 system prompt (truncated)
Examine file metadata: magic bytes, entropy, packers (UPX,
Themida), known hashes. JSON only.`,
    sampleVerdict: `{
  "threat":     "Packed loader (UPX)",
  "confidence": 0.78,
  "iocs":       ["sha256:9a3f…", "magic:MZ"]
}`,
  },
  A3: {
    role: 'MITRE mapper',
    llm:  'qwen-3-32b',
    concern: 'Maps observed TTPs to MITRE ATT&CK techniques',
    icon: '✪',
    primitives: ['RSM', 'Message ordering'],
    promptSnippet: `# A3 system prompt (truncated)
Take all sibling verdicts and the evidence; output MITRE
ATT&CK technique IDs (Txxxx) with confidence. JSON only.`,
    sampleVerdict: `{
  "threat":     "T1003.001 + T1071.001",
  "confidence": 0.88,
  "iocs":       ["T1003.001", "T1071.001"]
}`,
  },
  A4: {
    role: 'Auxiliary judge',
    llm:  'llama-3.3-70b',
    concern: 'Cross-checks the other four; tiebreaker',
    icon: '❖',
    primitives: ['Leader election', 'Fault tolerance'],
    promptSnippet: `# A4 system prompt (truncated)
You are the tiebreaker. Compare the four sibling verdicts;
flag contradictions; vote with the majority unless evidence
clearly contradicts. JSON only.`,
    sampleVerdict: `{
  "threat":     "consensus: Mimikatz",
  "confidence": 0.93,
  "iocs":       ["agreement:4/4"]
}`,
  },
};

/* ---------------- STATE ---------------- */
const STATE = {
  agents: {},               // agentId -> { state, view, term, alive, container, lastSent[], lastRecv[] }
  selectedAgent: null,
  paused:        false,
  queue:         [],        // queued WS messages while paused
  lastView:      0,
  lastSeq:       0,
  lastPrimary:   'A0',
  prepareVotes:  {},        // key "view:seq" -> Set(senders)
  commitVotes:   {},
  preprepareDigests: {},    // key "sender:view:seq" -> digest (for equiv detection)
  msgCounts:     { total: 0, byType: {} },
  replicaHashes: {},        // agentId -> hash str
  currentScenario: 'happy',
  latency:       1500,      // arrow animation duration (ms)
  speed:         1.0,
  startTs:       Date.now(),
  ws:            null,
  wsConnected:   false,
  mockTimer:     null,

  /* Narration pacing: real PBFT bursts ~10 messages in <50ms.
     We queue and replay them at a controlled cadence so the prof can
     follow each move and read the explanation. */
  narrationGap:  900,       // ms between dequeued non-heartbeat messages
  narrationQueue: [],
  narrationTimer: null,
};

/* Initialise per-agent state */
CONFIG.agents.forEach((id, i) => {
  STATE.agents[id] = {
    id,
    state: i === 0 ? 'leader' : 'idle',
    view: 0,
    term: 0,
    alive: true,
    containerStatus: 'running',
    lastSent: [],
    lastRecv: [],
  };
});

/* ---------------- UTIL ---------------- */
const Util = {
  $:  (sel, root = document) => root.querySelector(sel),
  $$: (sel, root = document) => Array.from(root.querySelectorAll(sel)),
  ce: (tag, attrs = {}, ...kids) => {
    const el = document.createElementNS(
      tag === 'svg' || /^[a-z]+$/.test(tag) && Util._svgTags.has(tag)
        ? 'http://www.w3.org/2000/svg' : 'http://www.w3.org/1999/xhtml',
      tag
    );
    for (const k in attrs) {
      if (k === 'class') el.setAttribute('class', attrs[k]);
      else if (k === 'text') el.textContent = attrs[k];
      else if (k.startsWith('on') && typeof attrs[k] === 'function') {
        el.addEventListener(k.slice(2).toLowerCase(), attrs[k]);
      } else if (attrs[k] !== undefined && attrs[k] !== null) {
        el.setAttribute(k, attrs[k]);
      }
    }
    kids.forEach(k => el.appendChild(typeof k === 'string' ? document.createTextNode(k) : k));
    return el;
  },
  _svgTags: new Set([
    'svg', 'g', 'circle', 'line', 'path', 'text', 'rect', 'polygon',
    'polyline', 'defs', 'marker', 'tspan', 'ellipse', 'use', 'foreignObject',
  ]),
  /* Position N agents on a regular polygon */
  ringPositions(n, radius) {
    const out = [];
    for (let i = 0; i < n; i++) {
      const angle = (-Math.PI / 2) + (2 * Math.PI * i) / n;
      out.push({ x: Math.cos(angle) * radius, y: Math.sin(angle) * radius });
    }
    return out;
  },
  fmtTs(t = Date.now()) {
    const dt = (t - STATE.startTs) / 1000;
    return dt.toFixed(3).padStart(7, '0');
  },
  digest(s) {
    /* trivial display-only hash */
    let h = 0;
    for (let i = 0; i < s.length; i++) {
      h = (h << 5) - h + s.charCodeAt(i);
      h |= 0;
    }
    return ('0000000' + (h >>> 0).toString(16)).slice(-8);
  },
  shortHash(h) { return h ? h.slice(0, 12) + '…' : '—'; },
  prefersReducedMotion() {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  },
  delay(ms) { return new Promise(r => setTimeout(r, ms)); },
  randInt(lo, hi) { return Math.floor(Math.random() * (hi - lo + 1)) + lo; },
};

/* ---------------- API ---------------- */
const Api = {
  async _fetch(path, opts) {
    try {
      const r = await fetch(CONFIG.apiBase + path, opts);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const ct = r.headers.get('content-type') || '';
      return ct.includes('json') ? r.json() : r.text();
    } catch (e) {
      console.warn('[Api] ' + path + ' failed:', e.message);
      return null;
    }
  },
  cluster()       { return this._fetch('/cluster'); },
  audit(p = {})   { const q = new URLSearchParams(p).toString(); return this._fetch('/audit' + (q ? '?' + q : '')); },
  replicas()      { return this._fetch('/replicas'); },
  fire(body)      { return this._fetch('/fire',    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); },
  control(body)   { return this._fetch('/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); },
  container(name, action) { return this._fetch('/container/' + name + '/' + action, { method: 'POST' }); },
  health()        { return this._fetch('/health'); },
};

/* ============================================================
 * SECTION 1 — HERO
 * ============================================================ */
const Hero = {
  el: null,
  positions: [],
  rotated: false,

  init() {
    this.el = document.getElementById('heroRingGroup');
    if (!this.el) return;

    this.positions = Util.ringPositions(5, CONFIG.heroRadius);
    this._draw();

    /* one-shot rotation */
    if (!Util.prefersReducedMotion()) {
      const ring = document.getElementById('heroRing');
      ring.style.transition = 'transform 8s ease-out';
      requestAnimationFrame(() => {
        ring.style.transform = 'rotate(360deg)';
      });
    }

    /* idle pulses */
    if (!Util.prefersReducedMotion()) {
      this._schedulePulse();
      this._scheduleByzantineFlash();
    }
  },

  _draw() {
    /* connecting lines */
    for (let i = 0; i < 5; i++) {
      const a = this.positions[i];
      for (let j = i + 1; j < 5; j++) {
        const b = this.positions[j];
        this.el.appendChild(Util.ce('line', {
          x1: a.x, y1: a.y, x2: b.x, y2: b.y,
          stroke: 'rgba(34, 211, 238, 0.18)',
          'stroke-width': 1,
        }));
      }
    }
    /* nodes */
    CONFIG.agents.forEach((id, i) => {
      const p = this.positions[i];
      const g = Util.ce('g', { transform: `translate(${p.x},${p.y})`, id: 'hero-' + id });
      g.appendChild(Util.ce('circle', {
        r: 22, fill: '#0B1437', stroke: '#22D3EE', 'stroke-width': 1.5,
      }));
      g.appendChild(Util.ce('text', {
        text: id, 'text-anchor': 'middle', 'dominant-baseline': 'central',
        fill: '#FFFFFF', 'font-family': 'JetBrains Mono, monospace',
        'font-size': 11, 'font-weight': 600,
      }));
      this.el.appendChild(g);
    });
  },

  _schedulePulse() {
    if (document.visibilityState !== 'visible') {
      setTimeout(() => this._schedulePulse(), 2000);
      return;
    }
    const a = Util.randInt(0, 4);
    let b = Util.randInt(0, 4);
    while (b === a) b = Util.randInt(0, 4);
    this._pulseLine(a, b);
    setTimeout(() => this._schedulePulse(), Util.randInt(2000, 3500));
  },

  _pulseLine(i, j) {
    const a = this.positions[i];
    const b = this.positions[j];
    const line = Util.ce('line', {
      x1: a.x, y1: a.y, x2: a.x, y2: a.y,
      stroke: '#22D3EE', 'stroke-width': 1.6,
      'stroke-linecap': 'round',
    });
    line.style.opacity = 0.9;
    this.el.appendChild(line);

    const t0 = performance.now();
    const dur = 700;
    const step = (t) => {
      const k = Math.min(1, (t - t0) / dur);
      line.setAttribute('x2', a.x + (b.x - a.x) * k);
      line.setAttribute('y2', a.y + (b.y - a.y) * k);
      if (k < 1) requestAnimationFrame(step);
      else {
        line.style.transition = 'opacity 400ms';
        line.style.opacity = 0;
        setTimeout(() => line.remove(), 500);
      }
    };
    requestAnimationFrame(step);
  },

  _scheduleByzantineFlash() {
    if (document.visibilityState !== 'visible') {
      setTimeout(() => this._scheduleByzantineFlash(), 8000);
      return;
    }
    const id = CONFIG.agents[Util.randInt(0, 4)];
    const node = document.querySelector('#hero-' + id + ' circle');
    if (node) {
      const orig = node.getAttribute('fill');
      node.setAttribute('fill', '#FB7185');
      node.setAttribute('stroke', '#FB7185');
      setTimeout(() => {
        node.setAttribute('fill', orig);
        node.setAttribute('stroke', '#22D3EE');
      }, 1000);
    }
    setTimeout(() => this._scheduleByzantineFlash(), 8000);
  },
};

/* ============================================================
 * SECTION 2 — ARCHITECTURE
 * ============================================================ */
const Architecture = {
  svg: null,
  tooltip: null,
  panel: null,
  panelBody: null,

  init() {
    this.svg = document.getElementById('archDiagram');
    this.tooltip = document.getElementById('archTooltip');
    this.panel = document.getElementById('archSidePanel');
    this.panelBody = document.getElementById('archSidePanelBody');

    document.getElementById('archSidePanelClose')
      .addEventListener('click', () => this.closePanel());

    this._draw();
  },

  _draw() {
    const W = 980, H = 520;
    const agentW = 130, agentH = 70;
    const agentY = 30;
    const busY = 230;
    const sqliteY = 380;
    const sqliteW = 90, sqliteH = 70;

    const xs = CONFIG.agents.map((_, i) => 60 + i * ((W - 120 - agentW) / 4));

    /* Redis bus (rectangle) */
    const bus = Util.ce('rect', {
      x: 80, y: busY, width: W - 160, height: 60,
      rx: 12, fill: '#0B1437', stroke: '#22D3EE', 'stroke-width': 1.5,
      'data-arch': 'bus',
    });
    bus.style.cursor = 'help';
    bus.addEventListener('mouseenter', e => this._showTip(e, '<strong>REDIS BUS</strong>FIFO transport. Per-channel ordering. Tamper-evident audit via Redis Streams.'));
    bus.addEventListener('mouseleave', () => this._hideTip());
    this.svg.appendChild(bus);
    this.svg.appendChild(Util.ce('text', {
      x: W / 2, y: busY + 36, fill: '#22D3EE',
      'font-family': 'JetBrains Mono, monospace', 'font-size': 14,
      'text-anchor': 'middle', 'font-weight': 600,
      text: 'REDIS  pub/sub  +  streams',
    }));

    /* agent boxes */
    CONFIG.agents.forEach((id, i) => {
      const x = xs[i];
      const meta = AGENT_META[id];
      const g = Util.ce('g', { 'data-agent': id, transform: `translate(${x},${agentY})` });
      g.style.cursor = 'pointer';

      g.appendChild(Util.ce('rect', {
        width: agentW, height: agentH, rx: 10,
        fill: '#FFFFFF', stroke: '#0B1437', 'stroke-width': 1.5,
      }));
      g.appendChild(Util.ce('text', {
        x: 12, y: 24, fill: '#0B1437',
        'font-family': 'JetBrains Mono, monospace', 'font-size': 14,
        'font-weight': 700, text: id,
      }));
      g.appendChild(Util.ce('text', {
        x: 12, y: 42, fill: '#64748B',
        'font-family': 'Inter, sans-serif', 'font-size': 11, text: meta.role,
      }));
      g.appendChild(Util.ce('text', {
        x: 12, y: 58, fill: '#22D3EE',
        'font-family': 'JetBrains Mono, monospace', 'font-size': 10, text: meta.llm,
      }));

      g.addEventListener('mouseenter', e => this._showTip(e,
        `<strong>${id} — ${meta.role}</strong>${meta.llm}<br>${meta.concern}`));
      g.addEventListener('mouseleave', () => this._hideTip());
      g.addEventListener('click', () => this.openPanel(id));

      this.svg.appendChild(g);

      /* dashed line agent → bus */
      this.svg.appendChild(Util.ce('line', {
        x1: x + agentW / 2, y1: agentY + agentH,
        x2: x + agentW / 2, y2: busY,
        stroke: '#94A3B8', 'stroke-width': 1, 'stroke-dasharray': '4 3',
      }));

      /* sqlite icons */
      const sx = x + (agentW - sqliteW) / 2;
      const sqliteCx = sx + sqliteW / 2;
      /* dashed line bus → sqlite */
      this.svg.appendChild(Util.ce('line', {
        x1: x + agentW / 2, y1: busY + 60,
        x2: sqliteCx, y2: sqliteY,
        stroke: '#94A3B8', 'stroke-width': 1, 'stroke-dasharray': '4 3',
      }));

      const sg = Util.ce('g', { 'data-arch': 'sqlite', transform: `translate(${sx},${sqliteY})` });
      sg.style.cursor = 'help';
      sg.appendChild(Util.ce('rect', {
        width: sqliteW, height: sqliteH, rx: 8,
        fill: '#F8FAFC', stroke: '#0B1437', 'stroke-width': 1.2,
      }));
      sg.appendChild(Util.ce('text', {
        x: sqliteW / 2, y: 26, 'text-anchor': 'middle', fill: '#0B1437',
        'font-family': 'JetBrains Mono, monospace', 'font-size': 10,
        'font-weight': 600, text: 'case-log',
      }));
      sg.appendChild(Util.ce('text', {
        x: sqliteW / 2, y: 44, 'text-anchor': 'middle', fill: '#64748B',
        'font-family': 'JetBrains Mono, monospace', 'font-size': 9, text: id + '.db',
      }));
      sg.appendChild(Util.ce('text', {
        x: sqliteW / 2, y: 60, 'text-anchor': 'middle', fill: '#22D3EE',
        'font-family': 'JetBrains Mono, monospace', 'font-size': 9, text: 'sqlite',
      }));
      sg.addEventListener('mouseenter', e => this._showTip(e,
        '<strong>SQLITE LOG</strong>Append-only. Identical hash on all 5 replicas after each commit.'));
      sg.addEventListener('mouseleave', () => this._hideTip());
      this.svg.appendChild(sg);
    });
  },

  _showTip(e, html) {
    this.tooltip.innerHTML = html;
    const rect = this.svg.getBoundingClientRect();
    const canvasRect = this.svg.parentElement.getBoundingClientRect();
    this.tooltip.style.left = (e.clientX - canvasRect.left) + 'px';
    this.tooltip.style.top  = (e.clientY - canvasRect.top) + 'px';
    this.tooltip.classList.add('visible');
    this.tooltip.setAttribute('aria-hidden', 'false');
  },
  _hideTip() {
    this.tooltip.classList.remove('visible');
    this.tooltip.setAttribute('aria-hidden', 'true');
  },

  openPanel(id) {
    const meta = AGENT_META[id];
    if (!meta) return;
    this.panelBody.innerHTML = `
      <h3>${id} <span style="color:#64748B; font-weight:400; font-size:0.75em;">${meta.role}</span></h3>
      <dl class="sp-meta">
        <dt>LLM</dt>       <dd class="mono">${meta.llm}</dd>
        <dt>Focus</dt>     <dd>${meta.concern}</dd>
        <dt>Container</dt> <dd class="mono">bmafs-${id.toLowerCase()}</dd>
      </dl>

      <p class="panel-title" style="font-size:0.75rem;">PROMPT (excerpt)</p>
      <pre>${meta.promptSnippet}</pre>

      <p class="panel-title" style="font-size:0.75rem;">SAMPLE VERDICT</p>
      <pre>${meta.sampleVerdict}</pre>

      <p class="panel-title" style="font-size:0.75rem;">DSS PRIMITIVES</p>
      <ul>
        ${meta.primitives.map(p => `<li>${p}</li>`).join('')}
      </ul>
    `;
    this.panel.classList.add('open');
    this.panel.setAttribute('aria-hidden', 'false');
  },

  closePanel() {
    this.panel.classList.remove('open');
    this.panel.setAttribute('aria-hidden', 'true');
  },
};

/* ============================================================
 * SECTION 3 — LIVE SIMULATOR
 * ============================================================ */
const Simulator = {
  ringSvg:    null,
  arrowsLayer:null,
  agentsLayer:null,
  positions:  [],
  ws:         null,
  reconnectTimer: null,
  logTail:    null,
  logTailPaused: false,
  currentPhase: 'idle',
  replicaPollTimer: null,

  init() {
    this.ringSvg     = document.getElementById('simRing');
    this.arrowsLayer = document.getElementById('simArrowsLayer');
    this.agentsLayer = document.getElementById('simAgentsLayer');
    this.logTail     = document.getElementById('logTail');

    this.positions = Util.ringPositions(5, CONFIG.ringRadius);
    this._drawAgents();
    this._wireControls();
    this._buildContainerRows();
    this._buildCustomFaultRows();
    this._renderMsgCounts();
    this._renderReplicaRows();

    /* log tail: pause auto-scroll on hover */
    this.logTail.addEventListener('mouseenter', () => { this.logTailPaused = true; });
    this.logTail.addEventListener('mouseleave', () => { this.logTailPaused = false; });

    /* WebSocket */
    this._connectWebSocket();

    /* Replica polling */
    this._startReplicaPoll();

    /* initial cluster fetch */
    Api.cluster().then(c => {
      if (c && Array.isArray(c.agents)) {
        c.agents.forEach(a => {
          const local = STATE.agents[a.id];
          if (local) {
            local.state = a.state || local.state;
            local.view  = a.view  ?? local.view;
            local.term  = a.term  ?? local.term;
            local.alive = a.alive ?? local.alive;
            local.containerStatus = a.container_status || local.containerStatus;
          }
          if (a.state === 'leader') STATE.lastPrimary = a.id;
        });
        this._refreshAllAgents();
        this._refreshContainerRows();
      }
    });

    /* visibility-aware loop tick: keep polling lightweight */
  },

  /* ---- canvas drawing ---- */
  _drawAgents() {
    this.agentsLayer.innerHTML = '';
    CONFIG.agents.forEach((id, i) => {
      const p = this.positions[i];
      const meta = AGENT_META[id];
      const g = Util.ce('g', {
        class: 'agent-circle',
        transform: `translate(${p.x},${p.y})`,
        'data-agent': id,
        'data-state': STATE.agents[id].state,
        tabindex: '0',
        'aria-label': id + ' agent — ' + meta.role,
      });
      g.appendChild(Util.ce('circle', { class: 'agent-bg', r: CONFIG.agentRadius, fill: '#0B1437', stroke: '#22D3EE', 'stroke-width': 2 }));
      g.appendChild(Util.ce('text', { class: 'agent-label', y: -4, text: id }));
      g.appendChild(Util.ce('text', { class: 'agent-icon',  y: 14, text: meta.icon }));
      /* overlay group for state markers (star, X, skull, etc) */
      g.appendChild(Util.ce('g', { class: 'agent-overlay' }));

      g.addEventListener('click', () => this._selectAgent(id));
      g.addEventListener('keypress', (e) => { if (e.key === 'Enter' || e.key === ' ') this._selectAgent(id); });

      this.agentsLayer.appendChild(g);
    });
  },

  _refreshAllAgents() {
    CONFIG.agents.forEach(id => this._refreshAgentVisuals(id));
  },

  _refreshAgentVisuals(id) {
    const node = this.agentsLayer.querySelector(`[data-agent="${id}"]`);
    if (!node) return;
    const a = STATE.agents[id];
    node.setAttribute('data-state', a.state);

    /* overlay icons (star for leader, X for silent, skull for crashed) */
    const overlay = node.querySelector('.agent-overlay');
    overlay.innerHTML = '';
    if (a.state === 'leader') {
      overlay.appendChild(Util.ce('text', {
        y: -CONFIG.agentRadius - 6, 'text-anchor': 'middle',
        fill: '#FBBF24', 'font-size': 14, 'font-weight': 700,
        text: '★',
      }));
    } else if (a.state === 'byz-silent') {
      overlay.appendChild(Util.ce('text', {
        x: 0, y: 5, 'text-anchor': 'middle', fill: '#FFFFFF',
        'font-size': 22, 'font-weight': 700, text: '×',
      }));
    } else if (a.state === 'crashed') {
      overlay.appendChild(Util.ce('text', {
        x: 0, y: 5, 'text-anchor': 'middle', fill: '#FFFFFF',
        'font-size': 16, text: '☠',
      }));
    }
    /* selection ring handled via .selected class */
    if (STATE.selectedAgent === id) node.classList.add('selected');
    else node.classList.remove('selected');
  },

  setAgentState(id, state) {
    if (!STATE.agents[id]) return;
    STATE.agents[id].state = state;
    this._refreshAgentVisuals(id);
  },

  flashCommitted(id) {
    const prev = STATE.agents[id].state;
    this.setAgentState(id, 'committed');
    setTimeout(() => {
      /* restore prior state unless the agent has since become leader/byz */
      if (STATE.agents[id].state === 'committed') {
        this.setAgentState(id, prev === 'committed' ? 'idle' : prev);
      }
    }, 500);
  },

  /* ---- arrows (message animation) ---- */
  drawArrow(from, to, type) {
    const fIdx = CONFIG.agents.indexOf(from);
    const tIdx = CONFIG.agents.indexOf(to);
    if (fIdx < 0 || tIdx < 0 || fIdx === tIdx) return;
    const a = this.positions[fIdx];
    const b = this.positions[tIdx];

    /* short the line so head doesn't pierce circle */
    const dx = b.x - a.x, dy = b.y - a.y;
    const len = Math.hypot(dx, dy);
    const r = CONFIG.agentRadius + 4;
    const sx = a.x + dx * (r / len),  sy = a.y + dy * (r / len);
    const ex = b.x - dx * (r / len),  ey = b.y - dy * (r / len);

    const styleMap = {
      pre_prepare:  { color: '#22D3EE', width: 2,   marker: 'arrowHeadCyan'  },
      prepare:      { color: '#FFFFFF', width: 1.5, marker: 'arrowHeadCyan'  },
      commit:       { color: '#FFFFFF', width: 3,   marker: 'arrowHeadCyan'  },
      reply:        { color: '#34D399', width: 2,   marker: 'arrowHeadGreen' },
      request_vote: { color: '#FBBF24', width: 1.5, marker: 'arrowHeadAmber' },
      vote_granted: { color: '#34D399', width: 2,   marker: 'arrowHeadGreen' },
    };
    const sty = styleMap[type] || { color: '#94A3B8', width: 1, marker: 'arrowHeadNavy' };

    const line = Util.ce('line', {
      class: 'msg-arrow',
      x1: sx, y1: sy, x2: sx, y2: sy,
      stroke: sty.color,
      'stroke-width': sty.width,
      'marker-end': `url(#${sty.marker})`,
    });
    this.arrowsLayer.appendChild(line);

    if (Util.prefersReducedMotion()) {
      line.setAttribute('x2', ex);
      line.setAttribute('y2', ey);
      setTimeout(() => line.remove(), CONFIG.arrowFade);
      return;
    }

    const dur = STATE.latency / STATE.speed;
    const t0 = performance.now();
    const step = (t) => {
      const k = Math.min(1, (t - t0) / dur);
      line.setAttribute('x2', sx + (ex - sx) * k);
      line.setAttribute('y2', sy + (ey - sy) * k);
      if (k < 1) requestAnimationFrame(step);
      else {
        line.style.transition = `opacity ${CONFIG.arrowFade}ms`;
        line.style.opacity = 0;
        setTimeout(() => line.remove(), CONFIG.arrowFade + 50);
      }
    };
    requestAnimationFrame(step);
  },

  /* broadcast helper */
  broadcastFrom(sender, type) {
    CONFIG.agents.forEach(id => {
      if (id !== sender) this.drawArrow(sender, id, type);
    });
  },

  /* ---- WebSocket ---- */
  _connectWebSocket() {
    try {
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = proto + '//' + location.host + CONFIG.wsUrl;
      this.ws = new WebSocket(url);
      this.ws.onopen    = () => this._onWsOpen();
      this.ws.onmessage = (e) => this._onWsMessage(e);
      this.ws.onclose   = () => this._onWsClose();
      this.ws.onerror   = () => { /* close handler will retry */ };
    } catch (e) {
      this._onWsClose();
    }
  },

  _onWsOpen() {
    STATE.wsConnected = true;
    this._setWsIndicator(true);
    if (STATE.mockTimer) { clearInterval(STATE.mockTimer); STATE.mockTimer = null; }
  },

  _onWsClose() {
    STATE.wsConnected = false;
    this._setWsIndicator(false);
    /* retry */
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => this._connectWebSocket(), 4000);
    /* fall back to mock stream so the demo still feels alive */
    if (CONFIG.mockOnFail && !STATE.mockTimer) this._startMockStream();
  },

  _onWsMessage(e) {
    let msg;
    try { msg = JSON.parse(e.data); }
    catch { return; }
    if (STATE.paused) {
      STATE.queue.push(msg);
      return;
    }
    this._ingest(msg);
  },

  /* Route every incoming message:
     - Heartbeats are housekeeping; apply immediately, never queue.
     - Everything else is "interesting"; queue it so we can pace
       the visualization at human-readable speed and narrate each move.
  */
  _ingest(msg) {
    if (!msg || !msg.type) return;
    if (msg.type === 'heartbeat' || !STATE.narrationEnabled) {
      this._handleMessage(msg);
      this._updateNarrationCounter();
      return;
    }
    STATE.narrationQueue.push(msg);
    this._updateNarrationCounter();
    this._kickNarration();
  },

  _kickNarration() {
    if (STATE.narrationTimer || STATE.paused) return;
    const drain = () => {
      if (STATE.paused) { STATE.narrationTimer = null; return; }
      const msg = STATE.narrationQueue.shift();
      if (!msg) { STATE.narrationTimer = null; this._updateNarrationCounter(); return; }
      this._handleMessage(msg);
      this._narrate(msg);
      this._updateNarrationCounter();
      STATE.narrationTimer = setTimeout(drain, STATE.narrationGap / STATE.speed);
    };
    drain();
  },

  _updateNarrationCounter() {
    const el = document.getElementById('narrationCounter');
    if (!el) return;
    const n = STATE.narrationQueue.length;
    el.textContent = n === 0 ? 'idle' : `${n} queued`;
    el.classList.toggle('has-queue', n > 0);
  },

  /* Convert a wire-level message into a 1-line plain-English explanation
     and paint the narration banner. */
  _narrate(msg) {
    const t = msg.type;
    const sender = msg.sender || msg.id || '?';
    const v = msg.view, s = msg.seq;
    let icon = '·', tone = '', title = t.toUpperCase().replace('_', '-'), desc = '';

    switch (t) {
      case 'evidence_proposed':
        icon = '!'; tone = ''; title = 'EVIDENCE FIRED';
        desc = `${sender} pushed a new artifact (case=${msg.evidence?.case_id || '—'}). All 5 agents will analyze it.`;
        break;
      case 'pre_prepare':
        icon = '1'; tone = '';
        title = `PHASE 1 — PRE-PREPARE  (view=${v}, seq=${s})`;
        desc = `Primary ${sender} proposes that this be the next entry. Followers will validate the digest and vote PREPARE.`;
        break;
      case 'prepare':
        icon = '2'; tone = '';
        title = `PHASE 2 — PREPARE  (view=${v}, seq=${s})`;
        const prepSet = STATE.prepareVotes[`${v}:${s}`];
        const prepHave = prepSet ? prepSet.size : 0;
        desc = `${sender} validated the proposal. ${prepHave}/3 prepares so far — once 2f+1 (=3) honest agents prepare, COMMIT phase begins.`;
        break;
      case 'commit':
        icon = '3'; tone = '';
        title = `PHASE 3 — COMMIT  (view=${v}, seq=${s})`;
        const comSet = STATE.commitVotes[`${v}:${s}`];
        const comHave = comSet ? comSet.size : 0;
        desc = `${sender} saw 2f+1 prepares and is locking in. ${comHave}/3 commits so far — once 3 collected, the entry is final and applied to the case log.`;
        if (comHave >= 3) tone = 'good';
        break;
      case 'reply':
        icon = '✓'; tone = 'good';
        title = `COMMITTED  (seq=${s})`;
        desc = `${sender} appended seq=${s} to its SQLite case log. All honest replicas should converge on the same digest.`;
        break;
      case 'request_vote':
        icon = '?'; tone = 'warn';
        title = `RAFT — REQUEST VOTE  (term=${msg.term})`;
        desc = `${sender} timed out waiting for the leader and is running for office. It needs ⌈(n+1)/2⌉=3 votes to win term ${msg.term}.`;
        break;
      case 'vote_granted':
        icon = '✓'; tone = '';
        title = `VOTE GRANTED  (term=${msg.term})`;
        desc = `${sender} grants its vote to ${msg.candidate || msg.target || 'the candidate'} for term ${msg.term}.`;
        break;
      case 'new_view':
        icon = '★'; tone = 'good';
        title = `NEW LEADER ELECTED  (view=${msg.view ?? msg.term})`;
        desc = `${msg.leader || sender} won the election and is now PBFT primary. In-flight rounds are aborted and re-proposed.`;
        break;
      case 'control':
        icon = '⚙'; tone = 'warn';
        title = `CONTROL — ${(msg.action || '?').toUpperCase()}`;
        if (msg.action === 'set_byzantine') {
          const mode = msg.args?.mode || msg.mode || '?';
          desc = `Dashboard told ${msg.target} to behave as "${mode}". Watch how the protocol reacts.`;
          if (mode !== 'none') tone = 'bad';
        } else if (msg.action === 'force_election') {
          desc = `Dashboard kicked all agents into a fresh election so you can watch Raft run.`;
        } else {
          desc = `${msg.action} → ${msg.target}`;
        }
        break;
      default:
        icon = '·'; desc = `${sender} sent ${t}`;
    }

    const bar   = document.getElementById('narrationBar');
    const iEl   = document.getElementById('narrationIcon');
    const tEl   = document.getElementById('narrationTitle');
    const dEl   = document.getElementById('narrationDesc');
    if (!bar) return;
    bar.classList.remove('is-warn', 'is-bad', 'is-good', 'is-flash');
    if (tone) bar.classList.add('is-' + tone);
    /* re-trigger the flash animation */
    void bar.offsetWidth;
    bar.classList.add('is-flash');
    iEl.textContent = icon;
    tEl.textContent = title;
    dEl.textContent = desc;
    dEl.title       = desc;       /* full text on hover even when truncated */
  },

  _setWsIndicator(connected) {
    const ind = document.getElementById('wsIndicator');
    ind.classList.toggle('connected', connected);
    ind.querySelector('.ws-label').textContent = connected ? 'live' : 'offline';
    ind.title = connected ? 'WebSocket connected' : 'WebSocket disconnected';
  },

  /* ---- core message handler ---- */
  _handleMessage(msg) {
    if (!msg || !msg.type) return;
    const sender = msg.sender || msg.id;
    if (!sender) return;

    /* counts */
    STATE.msgCounts.total++;
    STATE.msgCounts.byType[msg.type] = (STATE.msgCounts.byType[msg.type] || 0) + 1;

    switch (msg.type) {
      case 'heartbeat':
        if (STATE.agents[sender]) {
          STATE.agents[sender].alive = true;
          if (msg.view !== undefined) STATE.agents[sender].view = msg.view;
        }
        break;

      case 'pre_prepare':
      case 'prepare':
      case 'commit':
      case 'reply':
        this.broadcastFrom(sender, msg.type);
        this._trackAgentMsg(sender, msg, 'sent');
        this._updatePhase(msg.type);
        if (msg.view !== undefined && msg.seq !== undefined) {
          STATE.lastView = Math.max(STATE.lastView, msg.view);
          STATE.lastSeq  = Math.max(STATE.lastSeq, msg.seq);
        }
        if (msg.type === 'pre_prepare' && msg.digest !== undefined) {
          /* equivocation detection */
          const k = `${sender}:${msg.view}:${msg.seq}`;
          const prev = STATE.preprepareDigests[k];
          if (prev && prev !== msg.digest) {
            this._appendLog({
              ts: msg.timestamp, sender, type: 'warn',
              text: `EQUIVOCATION: ${sender} sent two pre_prepares for (v${msg.view}, s${msg.seq})`,
            });
          }
          STATE.preprepareDigests[k] = msg.digest;
        }
        if (msg.type === 'prepare' && msg.view !== undefined && msg.seq !== undefined) {
          const k = `${msg.view}:${msg.seq}`;
          const set = STATE.prepareVotes[k] || (STATE.prepareVotes[k] = new Set());
          set.add(sender);
        }
        if (msg.type === 'commit' && msg.view !== undefined && msg.seq !== undefined) {
          const k = `${msg.view}:${msg.seq}`;
          const set = STATE.commitVotes[k] || (STATE.commitVotes[k] = new Set());
          set.add(sender);
          /* visual: commit flash */
          if (set.size >= 3) this.flashCommitted(sender);
        }
        this._updateQuorumBar();
        break;

      case 'request_vote':
        this.broadcastFrom(sender, 'request_vote');
        this.setAgentState(sender, 'candidate');
        break;

      case 'vote_granted':
        if (msg.target) this.drawArrow(sender, msg.target, 'vote_granted');
        else this.broadcastFrom(sender, 'vote_granted');
        break;

      case 'new_view':
        if (msg.primary) {
          STATE.lastPrimary = msg.primary;
          CONFIG.agents.forEach(id => {
            const s = id === msg.primary ? 'leader' : 'idle';
            this.setAgentState(id, s);
          });
        }
        break;

      case 'control':
        if (msg.action === 'set_byzantine' && msg.target && msg.mode) {
          const stateMap = { silent: 'byz-silent', liar: 'byz-liar', equivocator: 'byz-equiv', none: 'idle' };
          const mapped = stateMap[msg.mode] || 'idle';
          if (msg.target === '*') {
            CONFIG.agents.forEach(id => this.setAgentState(id, mapped === 'idle' && id === STATE.lastPrimary ? 'leader' : mapped));
          } else if (STATE.agents[msg.target]) {
            this.setAgentState(msg.target, mapped);
          }
        }
        break;

      default: break;
    }

    /* log everything */
    this._appendLog(msg);
    this._renderMsgCounts();
  },

  _trackAgentMsg(id, msg, dir) {
    const arr = dir === 'sent' ? STATE.agents[id].lastSent : STATE.agents[id].lastRecv;
    arr.unshift(`${msg.type}(v${msg.view ?? '-'},s${msg.seq ?? '-'})`);
    if (arr.length > 5) arr.pop();
    if (STATE.selectedAgent === id) this._renderInspector(id);
  },

  /* ---- log tail ---- */
  _appendLog(msg) {
    const ts = Util.fmtTs();
    let text;
    let cls = msg.type || 'info';

    if (msg.text) {
      text = msg.text;
    } else if (msg.type === 'heartbeat') {
      text = `${msg.sender} → cluster : HEARTBEAT(view=${msg.view ?? '-'})`;
    } else if (msg.type === 'pre_prepare') {
      text = `${msg.sender} → ALL : PRE-PREPARE(view=${msg.view}, seq=${msg.seq}, digest=0x${(msg.digest || '').slice(0, 6)}…)`;
    } else if (msg.type === 'prepare') {
      text = `${msg.sender} → ALL : PREPARE(view=${msg.view}, seq=${msg.seq})`;
    } else if (msg.type === 'commit') {
      text = `${msg.sender} → ALL : COMMIT(view=${msg.view}, seq=${msg.seq})`;
    } else if (msg.type === 'reply') {
      text = `${msg.sender} → client : REPLY(seq=${msg.seq})`;
    } else if (msg.type === 'request_vote') {
      text = `${msg.sender} → ALL : REQUEST-VOTE(term=${msg.term ?? '-'})`;
    } else if (msg.type === 'vote_granted') {
      text = `${msg.sender} → ${msg.target || 'ALL'} : VOTE-GRANTED(term=${msg.term ?? '-'})`;
    } else if (msg.type === 'control') {
      text = `${msg.sender} → ${msg.target} : CONTROL(${msg.action || ''})`;
    } else {
      text = `${msg.sender || '?'} : ${msg.type}`;
    }

    const div = document.createElement('div');
    div.className = 'log-line ' + cls;
    div.innerHTML = `<span class="ts">[${ts}]</span> ${text}`;
    this.logTail.appendChild(div);

    /* keep last 200 */
    while (this.logTail.childElementCount > 200) {
      this.logTail.removeChild(this.logTail.firstChild);
    }
    if (!this.logTailPaused) {
      this.logTail.scrollTop = this.logTail.scrollHeight;
    }
  },

  /* ---- phase pills ---- */
  _updatePhase(type) {
    const map = {
      pre_prepare: 'pre_prepare',
      prepare:     'prepare',
      commit:      'commit',
      reply:       'reply',
    };
    const phase = map[type] || this.currentPhase;
    if (phase === this.currentPhase) return;
    this.currentPhase = phase;
    Util.$$('.phase-pill').forEach(p => {
      p.classList.toggle('active', p.dataset.phase === phase);
    });
    /* committed glow when reply seen */
    if (type === 'reply') {
      setTimeout(() => {
        Util.$$('.phase-pill').forEach(p => p.classList.toggle('active', p.dataset.phase === 'committed'));
        this.currentPhase = 'committed';
      }, 400);
    }
  },

  /* ---- quorum bar ---- */
  _updateQuorumBar() {
    const k = `${STATE.lastView}:${STATE.lastSeq}`;
    const commitSet = STATE.commitVotes[k];
    const prepareSet = STATE.prepareVotes[k];

    let phase, count, missing;
    if (commitSet && commitSet.size > 0) {
      phase = 'COMMIT';
      count = commitSet.size;
      missing = CONFIG.agents.filter(id => !commitSet.has(id));
    } else {
      phase = 'PREPARE';
      count = prepareSet ? prepareSet.size : 0;
      missing = CONFIG.agents.filter(id => !prepareSet || !prepareSet.has(id));
    }
    const need = Math.max(0, 3 - count);
    document.getElementById('quorumTitle').textContent = `${phase}: ${count} / 3`;
    document.getElementById('quorumNeed').textContent = need === 0
      ? 'quorum reached'
      : `need ${need} more from {${missing.slice(0, need).join(', ')}}`;
    document.getElementById('quorumFill').style.width = Math.min(100, (count / 3) * 100) + '%';
  },

  /* ---- message counts ---- */
  _renderMsgCounts() {
    const root = document.getElementById('msgCounts');
    const types = ['pre_prepare', 'prepare', 'commit', 'reply', 'request_vote', 'vote_granted', 'heartbeat'];
    let html = `<div class="msg-count-row"><span class="label">total</span><span class="val">${STATE.msgCounts.total}</span></div>`;
    types.forEach(t => {
      const v = STATE.msgCounts.byType[t] || 0;
      html += `<div class="msg-count-row"><span class="label">${t}</span><span class="val">${v}</span></div>`;
    });
    root.innerHTML = html;
  },

  /* ---- replicas ---- */
  _renderReplicaRows() {
    const root = document.getElementById('replicaRows');
    root.innerHTML = '';
    CONFIG.agents.forEach(id => {
      const row = document.createElement('div');
      row.className = 'replica-row';
      row.dataset.agent = id;
      row.innerHTML = `<span class="agent">${id}</span><span class="hash mono">—</span><span class="check"></span>`;
      root.appendChild(row);
    });
  },

  _startReplicaPoll() {
    const tick = async () => {
      if (document.visibilityState !== 'visible') return;
      let data = await Api.replicas();
      if (!data) {
        /* synthesize from local state for the demo */
        const hashes = {};
        CONFIG.agents.forEach(id => {
          hashes[id] = Util.digest(`${id}|${STATE.lastView}|${STATE.lastSeq}`);
        });
        data = { replicas: CONFIG.agents.map(id => ({ id, hash: hashes[id] })) };
      }
      const counts = {};
      const list = data.replicas || [];
      list.forEach(r => { counts[r.hash] = (counts[r.hash] || 0) + 1; });
      const majority = Object.entries(counts).sort((a, b) => b[1] - a[1])[0]?.[0];
      let allMatch = true;
      list.forEach(r => {
        STATE.replicaHashes[r.id] = r.hash;
        const row = document.querySelector(`.replica-row[data-agent="${r.id}"]`);
        if (row) {
          row.querySelector('.hash').textContent = Util.shortHash(r.hash);
          const ok = r.hash === majority;
          row.classList.toggle('diverged', !ok);
          if (!ok) allMatch = false;
        }
      });
      const badge = document.getElementById('replicaBadge');
      badge.hidden = !(allMatch && list.length === 5);
    };
    tick();
    this.replicaPollTimer = setInterval(tick, CONFIG.replicaPoll);
  },

  /* ---- inspector ---- */
  _selectAgent(id) {
    STATE.selectedAgent = id;
    this._refreshAllAgents();
    this._renderInspector(id);
  },

  _renderInspector(id) {
    const root = document.getElementById('inspectorAgent');
    const a = STATE.agents[id];
    const meta = AGENT_META[id];
    root.innerHTML = `
      <div class="inspector-card">
        <div class="ic-id">
          <span class="ic-dot ${a.alive ? '' : 'down'}"></span>
          <span>${id}</span>
          <span style="color:#64748B; font-size:0.75rem; font-family:Inter;">${meta.role}</span>
        </div>
        <div class="ic-row"><span>LLM</span><strong>${meta.llm}</strong></div>
        <div class="ic-row"><span>Container</span><strong>${a.containerStatus}</strong></div>
        <div class="ic-row"><span>State</span><strong>${a.state}</strong></div>
        <div class="ic-row"><span>View</span><strong>${a.view}</strong></div>
        <div class="ic-row"><span>Term</span><strong>${a.term}</strong></div>

        <div class="ic-section">
          <div class="ic-section-title">Last 5 sent</div>
          <ul class="ic-msg-list">
            ${a.lastSent.length ? a.lastSent.map(m => `<li>→ ${m}</li>`).join('') : '<li>—</li>'}
          </ul>
        </div>
        <div class="ic-section">
          <div class="ic-section-title">Last 5 received</div>
          <ul class="ic-msg-list">
            ${a.lastRecv.length ? a.lastRecv.map(m => `<li>← ${m}</li>`).join('') : '<li>—</li>'}
          </ul>
        </div>

        <div class="ic-actions">
          <button class="btn btn-ghost btn-sm" data-act="crash" data-agent="${id}">Crash</button>
          <button class="btn btn-ghost btn-sm" data-act="restart" data-agent="${id}">Restart</button>
          <select data-act="byz" data-agent="${id}" aria-label="Make Byzantine">
            <option value="">Make Byzantine…</option>
            <option value="silent">silent</option>
            <option value="liar">liar</option>
            <option value="equivocator">equivocator</option>
          </select>
          <button class="btn btn-ghost btn-sm" data-act="honest" data-agent="${id}">Reset to honest</button>
        </div>
      </div>
    `;
    /* wire actions */
    Util.$$('[data-act]', root).forEach(el => {
      const act = el.dataset.act;
      const target = el.dataset.agent;
      if (el.tagName === 'BUTTON') {
        el.addEventListener('click', () => this._inspectorAction(target, act));
      } else if (el.tagName === 'SELECT') {
        el.addEventListener('change', () => {
          if (el.value) this._inspectorAction(target, 'byz', el.value);
        });
      }
    });
  },

  async _inspectorAction(id, act, arg) {
    const cName = 'bmafs-' + id.toLowerCase();
    if (act === 'crash')   { await Api.container(cName, 'stop');    this.setAgentState(id, 'crashed'); STATE.agents[id].containerStatus = 'stopped'; }
    if (act === 'restart') { await Api.container(cName, 'restart'); this.setAgentState(id, 'idle');    STATE.agents[id].containerStatus = 'running'; }
    if (act === 'byz') {
      await Api.control({ target: id, action: 'set_byzantine', args: { mode: arg } });
      const stateMap = { silent: 'byz-silent', liar: 'byz-liar', equivocator: 'byz-equiv' };
      this.setAgentState(id, stateMap[arg] || 'idle');
    }
    if (act === 'honest') {
      await Api.control({ target: id, action: 'set_byzantine', args: { mode: 'none' } });
      this.setAgentState(id, id === STATE.lastPrimary ? 'leader' : 'idle');
    }
    this._refreshContainerRows();
    this._renderInspector(id);
  },

  /* ---- container rows (left panel) ---- */
  _buildContainerRows() {
    const root = document.getElementById('containerRows');
    root.innerHTML = '';
    CONFIG.agents.forEach(id => {
      const cName = 'bmafs-' + id.toLowerCase();
      const row = document.createElement('div');
      row.className = 'container-row';
      row.dataset.agent = id;
      row.innerHTML = `
        <span class="cstatus" aria-hidden="true"></span>
        <span class="cname">${cName}</span>
        <span class="cbtns">
          <button class="cbtn" data-action="stop"    aria-label="Stop ${cName}">stop</button>
          <button class="cbtn" data-action="start"   aria-label="Start ${cName}">start</button>
          <button class="cbtn" data-action="restart" aria-label="Restart ${cName}">restart</button>
        </span>`;
      Util.$$('button', row).forEach(b => {
        b.addEventListener('click', async () => {
          await Api.container(cName, b.dataset.action);
          STATE.agents[id].containerStatus = b.dataset.action === 'stop' ? 'stopped' : 'running';
          if (b.dataset.action === 'stop') this.setAgentState(id, 'crashed');
          else this.setAgentState(id, id === STATE.lastPrimary ? 'leader' : 'idle');
          this._refreshContainerRows();
        });
      });
      root.appendChild(row);
    });
    this._refreshContainerRows();
  },

  _refreshContainerRows() {
    Util.$$('.container-row').forEach(row => {
      const id = row.dataset.agent;
      const a = STATE.agents[id];
      row.querySelector('.cstatus').classList.toggle('down', a.containerStatus !== 'running');
    });
  },

  /* ---- custom fault rows ---- */
  _buildCustomFaultRows() {
    const root = document.getElementById('customFaultRows');
    root.innerHTML = '';
    CONFIG.agents.forEach(id => {
      const row = document.createElement('div');
      row.className = 'custom-fault-row';
      row.innerHTML = `
        <span class="mono">${id}</span>
        <select aria-label="${id} mode" data-agent="${id}">
          <option value="none">honest</option>
          <option value="silent">silent</option>
          <option value="liar">liar</option>
          <option value="equivocator">equivocator</option>
        </select>
      `;
      root.appendChild(row);
    });
    document.getElementById('applyCustomFaults').addEventListener('click', async () => {
      const selects = Util.$$('#customFaultRows select');
      for (const s of selects) {
        await Api.control({ target: s.dataset.agent, action: 'set_byzantine', args: { mode: s.value } });
        const stateMap = { silent: 'byz-silent', liar: 'byz-liar', equivocator: 'byz-equiv', none: 'idle' };
        const tgt = s.dataset.agent;
        this.setAgentState(tgt, s.value === 'none' && tgt === STATE.lastPrimary ? 'leader' : stateMap[s.value]);
      }
    });
  },

  /* ---- controls wiring ---- */
  _wireControls() {
    /* scenario radios */
    Util.$$('input[name="scenario"]').forEach(r => {
      r.addEventListener('change', () => {
        STATE.currentScenario = r.value;
        document.getElementById('customFault').hidden = (r.value !== 'custom');
        Persistence.save();
      });
    });

    /* sliders */
    const lat = document.getElementById('latencySlider');
    const sp  = document.getElementById('speedSlider');
    const gap = document.getElementById('narrationGapSlider');
    const tog = document.getElementById('narrationToggle');

    const updateLat = () => { STATE.latency = +lat.value; document.getElementById('latencyVal').textContent = lat.value + 'ms'; Persistence.save(); };
    const updateSp  = () => { STATE.speed   = +sp.value;  document.getElementById('speedVal').textContent  = sp.value + 'x'; Persistence.save(); };
    const updateGap = () => {
      STATE.narrationGap = +gap.value;
      document.getElementById('narrationGapVal').textContent = gap.value + 'ms';
      Persistence.save();
    };
    const updateTog = () => {
      STATE.narrationEnabled = tog.checked;
      Persistence.save();
      /* If we just turned narration off, drain the queue immediately */
      if (!STATE.narrationEnabled) {
        while (STATE.narrationQueue.length) this._handleMessage(STATE.narrationQueue.shift());
        if (STATE.narrationTimer) { clearTimeout(STATE.narrationTimer); STATE.narrationTimer = null; }
        this._updateNarrationCounter();
      }
    };

    lat.addEventListener('input', updateLat);
    sp.addEventListener('input',  updateSp);
    gap.addEventListener('input', updateGap);
    tog.addEventListener('change', updateTog);
    /* Default narration ON */
    STATE.narrationEnabled = tog.checked;
    updateLat(); updateSp(); updateGap();

    /* playback */
    document.getElementById('runBtn').addEventListener('click', () => this.fireEvidence());
    document.getElementById('pauseBtn').addEventListener('click', () => this.pause());
    document.getElementById('resumeBtn').addEventListener('click', () => this.resume());
    document.getElementById('stepBtn').addEventListener('click',  () => this.step());
    document.getElementById('resetBtn').addEventListener('click', () => this.reset());
  },

  async fireEvidence(payload) {
    const body = payload || {
      case_id: 'case-' + Date.now(),
      content: 'lsass.exe accessed by suspicious process; mimikatz sekurlsa::logonpasswords pattern observed',
      artifact_type: 'memory_dump',
    };
    const r = await Api.fire(body);
    if (!r) {
      /* fall back to mock-fired round */
      this._mockRound();
    }
  },

  pause() {
    STATE.paused = true;
    document.getElementById('pauseBtn').disabled = true;
    document.getElementById('resumeBtn').disabled = false;
    document.getElementById('stepBtn').disabled = false;
  },
  resume() {
    STATE.paused = false;
    document.getElementById('pauseBtn').disabled = false;
    document.getElementById('resumeBtn').disabled = true;
    document.getElementById('stepBtn').disabled = true;
    /* drain pause-queue, then resume narration tick */
    while (STATE.queue.length) this._ingest(STATE.queue.shift());
    this._kickNarration();
  },
  step() {
    if (!STATE.paused && !STATE.narrationQueue.length && !STATE.queue.length) return;
    /* Prefer narration queue (ordered, narrated) over raw pause-queue */
    const m = STATE.narrationQueue.shift() || STATE.queue.shift();
    if (m) {
      this._handleMessage(m);
      if (m.type !== 'heartbeat') this._narrate(m);
      this._updateNarrationCounter();
    }
  },
  reset() {
    STATE.queue = [];
    STATE.narrationQueue = [];
    if (STATE.narrationTimer) { clearTimeout(STATE.narrationTimer); STATE.narrationTimer = null; }
    this._updateNarrationCounter();
    STATE.msgCounts = { total: 0, byType: {} };
    STATE.prepareVotes = {};
    STATE.commitVotes  = {};
    STATE.preprepareDigests = {};
    STATE.lastView = 0; STATE.lastSeq = 0;
    this.arrowsLayer.innerHTML = '';
    this.logTail.innerHTML = '';
    CONFIG.agents.forEach(id => {
      STATE.agents[id].lastSent = [];
      STATE.agents[id].lastRecv = [];
      this.setAgentState(id, id === STATE.lastPrimary ? 'leader' : 'idle');
    });
    this._renderMsgCounts();
    this._updateQuorumBar();
    Util.$$('.phase-pill').forEach(p => p.classList.toggle('active', p.dataset.phase === 'idle'));
    this.currentPhase = 'idle';
  },

  /* ---- mock stream (when WS / API unavailable) ---- */
  _startMockStream() {
    /* heartbeats every 1.5s */
    let beat = 0;
    STATE.mockTimer = setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      const id = CONFIG.agents[beat % 5];
      this._onWsMessage({ data: JSON.stringify({
        type: 'heartbeat', sender: id, timestamp: Date.now(), view: STATE.lastView,
      }) });
      beat++;
      /* every 8 heartbeats, run a mock consensus round */
      if (beat % 8 === 0) this._mockRound();
    }, 1500);
  },

  _mockRound() {
    const view = STATE.lastView || 1;
    const seq  = (STATE.lastSeq || 0) + 1;
    const digest = Util.digest('evidence-' + Date.now());
    const primary = STATE.lastPrimary;
    const honest  = CONFIG.agents.filter(id => {
      const s = STATE.agents[id].state;
      return s !== 'crashed' && s !== 'byz-silent';
    });

    const fakeMsg = (m, delayMs) => setTimeout(() => {
      this._onWsMessage({ data: JSON.stringify({ ...m, timestamp: Date.now() }) });
    }, delayMs);

    fakeMsg({ type: 'pre_prepare', sender: primary, view, seq, digest }, 100);
    honest.forEach((id, i) => {
      fakeMsg({ type: 'prepare', sender: id, view, seq, digest }, 700 + i * 120);
    });
    honest.forEach((id, i) => {
      fakeMsg({ type: 'commit', sender: id, view, seq, digest }, 1500 + i * 120);
    });
    fakeMsg({ type: 'reply', sender: primary, view, seq }, 2400);
  },
};

/* ============================================================
 * SECTION 4 — SCENARIOS
 * ============================================================ */
const Scenarios = {
  init() {
    Util.$$('[data-scenario]').forEach(el => {
      if (el.tagName === 'BUTTON') {
        const sc = el.dataset.scenario;
        el.addEventListener('click', () => this.run(sc));
      }
    });
    Util.$$('[data-replay]').forEach(el => {
      el.addEventListener('click', () => this.run(el.dataset.replay));
    });
  },

  run(id) {
    if (!this[id]) return;
    /* visual: mark card running */
    const card = document.querySelector(`.scenario-card[data-scenario="${id}"]`);
    if (card) card.classList.add('running');
    this[id]().finally(() => {
      if (card) card.classList.remove('running');
    });
  },

  toast(step, text, kind = '') {
    const stack = document.getElementById('toastStack');
    const div = document.createElement('div');
    div.className = 'toast' + (kind ? ' ' + kind : '');
    div.innerHTML = `<div class="toast-step">${step}</div>${text}`;
    stack.appendChild(div);
    setTimeout(() => {
      div.style.transition = 'opacity 400ms, transform 400ms';
      div.style.opacity = 0;
      div.style.transform = 'translateX(20px)';
      setTimeout(() => div.remove(), 500);
    }, 4500);
  },

  banner(id, show) {
    const b = document.querySelector(`[data-banner="${id}"]`);
    if (b) b.classList.toggle('visible', !!show);
  },

  scrollSim() {
    document.getElementById('simulator').scrollIntoView({ behavior: 'smooth', block: 'start' });
  },

  /* ----- S1 Happy Path ----- */
  async S1() {
    this.scrollSim();
    this.toast('Step 1', 'Reset cluster to all-honest mode');
    await Api.control({ target: '*', action: 'set_byzantine', args: { mode: 'none' } });
    CONFIG.agents.forEach(id => Simulator.setAgentState(id, id === STATE.lastPrimary ? 'leader' : 'idle'));
    await Util.delay(500);
    this.toast('Step 2', 'Fire mimikatz evidence into the cluster');
    await Simulator.fireEvidence({
      case_id: 'S1-' + Date.now(),
      content: 'lsass.exe accessed by suspicious process; mimikatz sekurlsa::logonpasswords pattern observed',
      artifact_type: 'memory_dump',
    });
    await Util.delay(3500);
    this.toast('Step 3', '5/5 commit — log hashes converge', 'ok');
    this.banner('S1', true);
  },

  /* ----- S2 One Byzantine Liar ----- */
  async S2() {
    this.scrollSim();
    this.toast('Step 1', 'Make A4 a Byzantine liar');
    await Api.control({ target: 'A4', action: 'set_byzantine', args: { mode: 'liar' } });
    Simulator.setAgentState('A4', 'byz-liar');
    await Util.delay(500);
    this.toast('Step 2', 'Fire Cobalt Strike PCAP evidence');
    await Simulator.fireEvidence({
      case_id: 'S2-' + Date.now(),
      content: 'Cobalt Strike beacon over 443/tcp',
      artifact_type: 'pcap',
    });
    await Util.delay(3500);
    this.toast('Step 3', '4 honest > 1 liar — commit succeeds', 'ok');
    this.banner('S2', true);
  },

  /* ----- S3 Two Byzantines (actually 3 silents to break liveness) ----- */
  async S3() {
    this.scrollSim();
    this.toast('Step 1', 'Silence A2, A3 and A4 (exceeds f bound)', 'warn');
    await Api.control({ target: 'A2', action: 'set_byzantine', args: { mode: 'silent' } });
    await Api.control({ target: 'A3', action: 'set_byzantine', args: { mode: 'silent' } });
    await Api.control({ target: 'A4', action: 'set_byzantine', args: { mode: 'silent' } });
    Simulator.setAgentState('A2', 'byz-silent');
    Simulator.setAgentState('A3', 'byz-silent');
    Simulator.setAgentState('A4', 'byz-silent');
    await Util.delay(500);
    this.toast('Step 2', 'Fire evidence — 2 honest cannot reach 2f+1', 'warn');
    await Simulator.fireEvidence({
      case_id: 'S3-' + Date.now(),
      content: 'Suspicious activity from compromised host',
      artifact_type: 'syslog',
    });
    await Util.delay(12000);
    this.toast('Step 3', 'Stalled — quorum unreachable', 'warn');
    this.banner('S3', true);
  },

  /* ----- S4 Leader Crash ----- */
  async S4() {
    this.scrollSim();
    const primary = STATE.lastPrimary || 'A0';
    this.toast('Step 1', `Stop primary ${primary}`);
    await Api.container('bmafs-' + primary.toLowerCase(), 'stop');
    Simulator.setAgentState(primary, 'crashed');
    STATE.agents[primary].containerStatus = 'stopped';
    Simulator._refreshContainerRows();
    await Util.delay(2000);
    this.toast('Step 2', 'View change in progress…');
    /* synthesize a new-view for the demo if backend doesn't push one */
    const idx = CONFIG.agents.indexOf(primary);
    const next = CONFIG.agents[(idx + 1) % 5];
    Simulator._handleMessage({ type: 'new_view', sender: next, primary: next, view: STATE.lastView + 1 });
    STATE.lastPrimary = next;
    await Util.delay(1500);
    this.toast('Step 3', `New leader ${next} — fire evidence`);
    await Simulator.fireEvidence({
      case_id: 'S4-' + Date.now(),
      content: 'Persistence mechanism via Run key',
      artifact_type: 'registry',
    });
    await Util.delay(3500);
    this.toast('Step 4', 'Commit succeeded under new leader', 'ok');
    this.banner('S4', true);
  },
};

/* ============================================================
 * SECTION 5 — THEORY
 * ============================================================ */
const Theory = {
  init() {
    this._initQuorumSlider();
    this._initGSTToggle();
    this._initCalculator();
  },

  _initQuorumSlider() {
    const slider = document.getElementById('theoryFSlider');
    const valEl  = document.getElementById('theoryFVal');
    const formEl = document.getElementById('theoryFormula');
    const warn   = document.getElementById('theoryWarning');
    const svg    = document.getElementById('quorumSvg');

    const draw = (f) => {
      const required = 3 * f + 1;
      const ok = required <= 5;
      valEl.textContent = f;
      formEl.textContent = `n ≥ 3f+1 = ${required} · current cluster has n=5  →  ${ok ? 'safe' : 'UNSAFE'}`;
      warn.hidden = ok;

      svg.innerHTML = '';
      const cx1 = 130, cx2 = 270, cy = 110, r = 80;
      const overlap = ok ? f + 1 : 0;
      svg.appendChild(Util.ce('circle', { cx: cx1, cy, r,
        fill: 'rgba(34, 211, 238, 0.18)',
        stroke: '#22D3EE', 'stroke-width': 2 }));
      svg.appendChild(Util.ce('circle', { cx: cx2, cy, r,
        fill: 'rgba(251, 113, 133, 0.18)',
        stroke: ok ? '#22D3EE' : '#FB7185', 'stroke-width': 2 }));
      svg.appendChild(Util.ce('text', { x: cx1 - 30, y: cy + 5, fill: '#0B1437',
        'font-family': 'JetBrains Mono, monospace', 'font-size': 12,
        text: 'Q1 (2f+1)' }));
      svg.appendChild(Util.ce('text', { x: cx2 - 30, y: cy + 5, fill: '#0B1437',
        'font-family': 'JetBrains Mono, monospace', 'font-size': 12,
        text: 'Q2 (2f+1)' }));
      svg.appendChild(Util.ce('text', { x: 200, y: 30, 'text-anchor': 'middle',
        fill: ok ? '#0B1437' : '#FB7185',
        'font-family': 'Inter, sans-serif', 'font-size': 13, 'font-weight': 600,
        text: ok ? `overlap ≥ f+1 = ${overlap} honest` : 'no honest overlap' }));
    };

    slider.addEventListener('input', () => draw(+slider.value));
    draw(+slider.value);
  },

  _initGSTToggle() {
    const btns = Util.$$('.gst-btn');
    const svg = document.getElementById('gstSvg');

    const draw = (mode) => {
      svg.innerHTML = '';
      const w = 600, h = 140;
      svg.appendChild(Util.ce('line', { x1: 30, y1: 70, x2: w - 30, y2: 70, stroke: '#94A3B8', 'stroke-dasharray': '3 3' }));
      svg.appendChild(Util.ce('text', { x: 30,    y: 25, fill: '#0B1437', 'font-family': 'JetBrains Mono, monospace', 'font-size': 11, text: 'sender' }));
      svg.appendChild(Util.ce('text', { x: w - 70,y: 25, fill: '#0B1437', 'font-family': 'JetBrains Mono, monospace', 'font-size': 11, text: 'receiver' }));

      const arrow = Util.ce('line', {
        x1: 60, y1: 70, x2: 60, y2: 70,
        stroke: mode === 'pre' ? '#FB7185' : '#34D399',
        'stroke-width': 3,
      });
      svg.appendChild(arrow);

      svg.appendChild(Util.ce('text', { x: 300, y: 110,
        'text-anchor': 'middle',
        fill: mode === 'pre' ? '#FB7185' : '#34D399',
        'font-family': 'Inter, sans-serif', 'font-size': 13, 'font-weight': 600,
        text: mode === 'pre'
          ? 'pre-GST: arrival unbounded — message stalls'
          : 'post-GST: arrival within Δ — protocol makes progress',
      }));

      if (Util.prefersReducedMotion()) {
        arrow.setAttribute('x2', mode === 'pre' ? 200 : w - 60);
        return;
      }
      const dur = mode === 'pre' ? 6000 : 1500;
      const target = mode === 'pre' ? 200 : w - 60;
      const t0 = performance.now();
      const step = (t) => {
        const k = Math.min(1, (t - t0) / dur);
        arrow.setAttribute('x2', 60 + (target - 60) * k);
        if (k < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    };

    btns.forEach(b => b.addEventListener('click', () => {
      btns.forEach(x => { x.classList.remove('active'); x.setAttribute('aria-selected', 'false'); });
      b.classList.add('active'); b.setAttribute('aria-selected', 'true');
      draw(b.dataset.mode);
    }));
    draw('pre');
  },

  _initCalculator() {
    const input = document.getElementById('quorumN');
    const out   = document.getElementById('quorumCalcOut');
    const draw = () => {
      const n = Math.max(1, +input.value || 1);
      const f = Math.floor((n - 1) / 3);
      const q = 2 * f + 1;
      out.innerHTML = `
        n = <strong>${n}</strong> agents<br>
        f<sub>max</sub> = ⌊(n-1)/3⌋ = <strong>${f}</strong> Byzantine<br>
        quorum size = 2f+1 = <strong>${q}</strong><br>
        tolerates <strong>${f}</strong> Byzantine agent${f === 1 ? '' : 's'}
      `;
    };
    input.addEventListener('input', draw);
    draw();
  },
};

/* ============================================================
 * KEYBOARD
 * ============================================================ */
const Keyboard = {
  init() {
    document.addEventListener('keydown', (e) => {
      if (e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT')) return;
      switch (e.key) {
        case ' ':
          e.preventDefault();
          STATE.paused ? Simulator.resume() : Simulator.pause();
          break;
        case 'ArrowRight':
          if (STATE.paused) Simulator.step();
          break;
        case 'r': case 'R':
          Simulator.reset();
          break;
        case '1': Scenarios.run('S1'); break;
        case '2': Scenarios.run('S2'); break;
        case '3': Scenarios.run('S3'); break;
        case '4': Scenarios.run('S4'); break;
        case '?': case '/':
          Help.open();
          break;
        case 'Escape':
          Help.close();
          Architecture.closePanel();
          break;
      }
    });
  },
};

/* ============================================================
 * HELP MODAL
 * ============================================================ */
const Help = {
  init() {
    document.getElementById('navHelpBtn').addEventListener('click', () => this.open());
    document.getElementById('helpClose').addEventListener('click',  () => this.close());
    Util.$$('[data-close-modal]').forEach(el => el.addEventListener('click', () => this.close()));
  },
  open()  { document.getElementById('helpModal').hidden = false; },
  close() { document.getElementById('helpModal').hidden = true;  },
};

/* ============================================================
 * PERSISTENCE
 * ============================================================ */
const Persistence = {
  save() {
    try {
      localStorage.setItem(CONFIG.storageKeys.scenario,     STATE.currentScenario);
      localStorage.setItem(CONFIG.storageKeys.latency,      String(STATE.latency));
      localStorage.setItem(CONFIG.storageKeys.speed,        String(STATE.speed));
      localStorage.setItem(CONFIG.storageKeys.narrationGap, String(STATE.narrationGap));
      localStorage.setItem(CONFIG.storageKeys.narrationOn,  STATE.narrationEnabled ? '1' : '0');
    } catch {/* ignore */}
  },
  restore() {
    try {
      const sc  = localStorage.getItem(CONFIG.storageKeys.scenario);
      const lat = localStorage.getItem(CONFIG.storageKeys.latency);
      const sp  = localStorage.getItem(CONFIG.storageKeys.speed);
      const gap = localStorage.getItem(CONFIG.storageKeys.narrationGap);
      const on  = localStorage.getItem(CONFIG.storageKeys.narrationOn);
      if (sc) {
        const r = document.querySelector(`input[name="scenario"][value="${sc}"]`);
        if (r) {
          r.checked = true;
          STATE.currentScenario = sc;
          document.getElementById('customFault').hidden = (sc !== 'custom');
        }
      }
      if (lat) {
        document.getElementById('latencySlider').value = lat;
        STATE.latency = +lat;
        document.getElementById('latencyVal').textContent = lat + 'ms';
      }
      if (sp) {
        document.getElementById('speedSlider').value = sp;
        STATE.speed = +sp;
        document.getElementById('speedVal').textContent = sp + 'x';
      }
      if (gap) {
        const el = document.getElementById('narrationGapSlider');
        if (el) {
          el.value = gap;
          STATE.narrationGap = +gap;
          document.getElementById('narrationGapVal').textContent = gap + 'ms';
        }
      }
      if (on !== null) {
        const tog = document.getElementById('narrationToggle');
        if (tog) {
          tog.checked = on === '1';
          STATE.narrationEnabled = tog.checked;
        }
      }
    } catch {/* ignore */}
  },
  trackSection() {
    /* observe sections for nav-active highlight + last-section memory */
    const links = Util.$$('.nav-links a');
    const map = {};
    links.forEach(l => map[l.getAttribute('href').slice(1)] = l);
    const obs = new IntersectionObserver(entries => {
      entries.forEach(e => {
        if (e.isIntersecting) {
          links.forEach(l => l.classList.remove('active'));
          if (map[e.target.id]) map[e.target.id].classList.add('active');
          try { localStorage.setItem(CONFIG.storageKeys.section, e.target.id); } catch {}
        }
      });
    }, { rootMargin: '-40% 0px -55% 0px' });
    Util.$$('section[id]').forEach(s => obs.observe(s));
  },
};

/* ============================================================
 * BOOT
 * ============================================================ */
document.addEventListener('DOMContentLoaded', () => {
  Hero.init();
  Architecture.init();
  Simulator.init();
  Scenarios.init();
  Theory.init();
  Keyboard.init();
  Help.init();
  Persistence.restore();
  Persistence.trackSection();

  /* hero CTA: playbook link */
  document.getElementById('ctaPlaybook').addEventListener('click', (e) => {
    e.preventDefault();
    /* try /docs/playbook first; fall back to alert */
    fetch('/docs/playbook', { method: 'HEAD' })
      .then(r => r.ok
        ? window.open('/docs/playbook', '_blank')
        : alert('Design doc: see BMAFS_IMPLEMENTATION_PLAYBOOK.md in the repo root.'))
      .catch(() => alert('Design doc: see BMAFS_IMPLEMENTATION_PLAYBOOK.md in the repo root.'));
  });
});

/* expose for debugging in console */
window.BMAFS = { CONFIG, STATE, Simulator, Scenarios, Theory, Architecture, Hero };
