"""Recognize common secret formats while suppressing all matched values."""

from __future__ import annotations

import re
from collections import defaultdict

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext

PATTERNS = [
    ("ASL-SECRET-001", "Private key material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical"),
    ("ASL-SECRET-002", "AWS access key pattern", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high"),
    ("ASL-SECRET-003", "GitHub token pattern", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "high"),
    ("ASL-SECRET-005", "JWT-like token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
    ("ASL-SECRET-006", "OpenAI-style API key pattern", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "high"),
    ("ASL-SECRET-007", "Google API key pattern", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "high"),
    ("ASL-SECRET-004", "Generic credential assignment", re.compile(r"(?i)\b(?:api[_-]?(?:key|token)|access[_-]?token|client[_-]?secret|password|passwd|secret|auth[_-]?token)\b[\"']?\s*[:=]\s*[\"']?([^\"'\s,;]{8,})"), "high"),
]
PLACEHOLDER_WORDS = ("example", "placeholder", "changeme", "your_", "your-", "dummy", "fake", "redacted", "xxxxx", "replace_me", "test_only")


class SecretAnalyzer:
    name = "secrets"
    category = "secrets_exposure"
    weight = 12.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        for path in context.iter_text_files():
            text = context.read_text(path)
            if text is None:
                continue
            output.files_examined += 1
            output.applicable = True
            occurrences = defaultdict(int)
            for line_number, line in enumerate(text.splitlines(), start=1):
                safe_line = _redact_known_patterns(line)
                occupied_spans: list[tuple[int, int]] = []
                for rule_id, title, pattern, severity in PATTERNS:
                    for match in pattern.finditer(line):
                        if any(match.start() < end and start < match.end() for start, end in occupied_spans):
                            continue
                        candidate = match.group(1) if match.lastindex else match.group(0)
                        if _is_placeholder(candidate):
                            continue
                        occupied_spans.append(match.span())
                        occurrence_key = (rule_id, safe_line)
                        occurrences[occurrence_key] += 1
                        output.findings.append(make_finding(
                            rule_id=rule_id, title=title,
                            description="A value matches a common credential or private-key pattern. The matched value is not included in the finding.",
                            severity=severity, confidence="medium" if rule_id in {"ASL-SECRET-004", "ASL-SECRET-005"} else "high",
                            category=self.category, context=context, path=path, line=line_number,
                            evidence="Credential-like material detected; value redacted.",
                            impact="Exposed credentials may enable unauthorized access to services or infrastructure.",
                            remediation="Remove the value from source control, rotate it, and load secrets from a protected environment or secret manager.",
                            identity=f"{safe_line}|occurrence={occurrences[occurrence_key]}"))
        output.message = "Recognized common secret patterns; custom formats may not be detected. Matched values are suppressed."
        return output



def _redact_known_patterns(line: str) -> str:
    """Produce a stable identity from a line without placing matched values in fingerprints."""
    result = line
    for _, _, pattern, _ in PATTERNS:
        if pattern.groups:
            result = pattern.sub(lambda match: match.group(0).replace(match.group(1), "[REDACTED]"), result)
        else:
            result = pattern.sub("[REDACTED]", result)
    return " ".join(result.split())[:500]


def _is_placeholder(value: str) -> bool:
    candidate = value.strip()
    low = candidate.lower()
    environment_reference = re.fullmatch(r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)", candidate)
    return bool(environment_reference) or len(candidate) < 8 or any(word in low for word in PLACEHOLDER_WORDS) or candidate in {"123456789012", "012345678901"}
