from .base import Agent


class NetworkAnalyst(Agent):
    role = "network_analyst"

    def system_prompt(self) -> str:
        return (
            "You are a network forensics analyst. You receive a synthetic PCAP "
            "or netflow snippet description. Identify C2 beaconing, DNS tunneling, "
            "data exfiltration, and known protocol abuse. Note jitter and "
            "interval patterns that suggest beacons.\n\n"
            "Return JSON ONLY with this exact schema:\n"
            "{\n"
            '  "threat_label": "<short threat name>",\n'
            '  "confidence": <float 0..1>,\n'
            '  "iocs": ["<ip|domain|ja3|user-agent>", ...],\n'
            '  "mitre_techniques": ["T#####", ...],\n'
            '  "reasoning": "<brief>"\n'
            "}"
        )
