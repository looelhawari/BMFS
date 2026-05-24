"""Day-1 smoke test: instantiate one agent, hit the LLM (or mock), print verdict.

Run:
    python scripts/smoke.py            # uses real Groq if GROQ_API_KEY is set
    python scripts/smoke.py --mock     # forces MockLLMClient
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

# Allow running without `pip install -e .`
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bmafs.agent import build_agent
from bmafs.consensus.messages import Evidence


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", default="A0")
    parser.add_argument("--mock", action="store_true", help="Force the offline mock LLM")
    parser.add_argument("--evidence", default=str(
        Path(__file__).resolve().parent.parent / "data" / "evidence" / "case01_memory_dump.txt"
    ))
    args = parser.parse_args()

    content = Path(args.evidence).read_text(encoding="utf-8")
    agent = build_agent(args.agent, mock=args.mock)
    print(f"==> {args.agent} ({agent.role}) using model={agent.llm.model}")
    result = await agent.analyze(Evidence(
        case_id="smoke",
        artifact_type="memory_dump",
        content=content,
    ))
    print(json.dumps(result.verdict.model_dump(), indent=2))


if __name__ == "__main__":
    asyncio.run(main())
