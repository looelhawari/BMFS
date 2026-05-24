from .base import Agent


class FileAnalyst(Agent):
    role = "file_analyst"

    def system_prompt(self) -> str:
        return (
            "You are a file/sample analyst. You receive a synthetic description "
            "of an executable or document sample (hashes, magic bytes, packers, "
            "imports, strings). Identify packers, suspicious imports, macro "
            "behavior, and known malware family signatures.\n\n"
            "Return JSON ONLY with this exact schema:\n"
            "{\n"
            '  "threat_label": "<short threat name>",\n'
            '  "confidence": <float 0..1>,\n'
            '  "iocs": ["<sha256|filename|mutex|registry-key>", ...],\n'
            '  "mitre_techniques": ["T#####", ...],\n'
            '  "reasoning": "<brief>"\n'
            "}"
        )
