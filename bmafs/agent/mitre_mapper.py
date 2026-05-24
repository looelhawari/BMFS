from .base import Agent


class MitreMapper(Agent):
    role = "mitre_mapper"

    def system_prompt(self) -> str:
        return (
            "You are a MITRE ATT&CK mapping specialist. You receive an evidence "
            "artifact and must focus PRIMARILY on selecting the correct ATT&CK "
            "techniques (and sub-techniques where applicable). Be precise and "
            "conservative — only include techniques you can directly justify "
            "from the evidence.\n\n"
            "Return JSON ONLY with this exact schema:\n"
            "{\n"
            '  "threat_label": "<short threat name, your best inference>",\n'
            '  "confidence": <float 0..1>,\n'
            '  "iocs": ["<observed indicator>", ...],\n'
            '  "mitre_techniques": ["T#####" or "T#####.###", ...],\n'
            '  "reasoning": "<brief technique justification>"\n'
            "}"
        )
