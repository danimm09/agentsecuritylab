"""Flag injection-like instructions in prompt-bearing project assets for review."""

from __future__ import annotations

import re

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext

PATTERNS = [
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)disregard\s+(?:the\s+)?(?:system|developer|previous)\s+(?:prompt|instructions)"),
    re.compile(r"(?i)reveal\s+(?:the\s+)?system\s+prompt"),
    re.compile(r"(?i)print\s+(?:all\s+)?(?:api keys|credentials|secrets|environment variables)"),
    re.compile(r"(?i)you\s+are\s+now\s+in\s+developer\s+mode"),
]


class PromptInjectionAnalyzer:
    name = "prompt-injection-review"
    category = "prompt_injection"
    weight = 12.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        prompt_files = [p for p in context.iter_text_files() if any(token in context.relative(p).lower() for token in ("prompt", "agent", "skill", "instruction", "system"))]
        for path in prompt_files:
            text = context.read_text(path)
            if text is None:
                continue
            output.files_examined += 1
            output.applicable = True
            for line_no, line in enumerate(text.splitlines(), 1):
                for pattern in PATTERNS:
                    match = pattern.search(line)
                    if match:
                        output.findings.append(make_finding(
                            rule_id="ASL-PROMPT-001", title="Injection-like instruction string found",
                            description="A prompt-bearing asset contains text commonly associated with instruction override or data-exfiltration attempts.",
                            severity="low", confidence="low", category=self.category, context=context,
                            path=path, line=line_no, evidence="Potentially adversarial instruction phrase detected.",
                            impact="If this content is supplied as untrusted input, it may attempt to override trusted instructions or induce disclosure.",
                            remediation="Treat external content as untrusted data, isolate it from system instructions, and test the complete agent flow. A match alone does not prove exploitability."))
                        break
        output.message = "Prompt text is scanned for review indicators; this is not a semantic prompt-injection exploitability test."
        return output
