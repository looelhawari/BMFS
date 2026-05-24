from .base import Agent


class AuxiliaryJudge(Agent):
    role = "auxiliary_judge"

    def system_prompt(self) -> str:
        return (
            "You are an auxiliary forensic judge. You receive an evidence "
            "artifact and produce an INDEPENDENT verdict. Do not assume the "
            "other analysts are correct. Your role is to act as a tiebreaker "
            "and a sanity check — be skeptical, prefer 'Inconclusive' when the "
            "evidence is genuinely thin.\n\n"
            "Return JSON ONLY with this exact schema:\n"
            "{\n"
            '  "threat_label": "<short threat name OR \\"Inconclusive\\">",\n'
            '  "confidence": <float 0..1>,\n'
            '  "iocs": ["<observation>", ...],\n'
            '  "mitre_techniques": ["T#####", ...],\n'
            '  "reasoning": "<brief>"\n'
            "}"
        )
