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
    ("ASL-SECRET-006", "OpenAI-style API key pattern", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "high"),
    ("ASL-SECRET-007", "Google API key pattern", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "high"),
    ("ASL-SECRET-008", "Slack token pattern", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"), "high"),
    ("ASL-SECRET-009", "Stripe live secret key pattern", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"), "critical"),
    ("ASL-SECRET-010", "GitLab personal access token pattern", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "high"),
    ("ASL-SECRET-011", "npm access token pattern", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"), "high"),
    ("ASL-SECRET-012", "PyPI API token pattern", re.compile(r"\bpypi-[A-Za-z0-9_-]{40,}\b"), "high"),
    ("ASL-SECRET-013", "Anthropic API key pattern", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "high"),
    ("ASL-SECRET-014", "Bearer token pattern", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/_-]{20,}={0,2})"), "high"),
    ("ASL-SECRET-015", "Credential embedded in URL", re.compile(r"(?i)\bhttps?://[^/\s:@]+:([^@\s/]{8,})@[^\s]+"), "high"),
    ("ASL-SECRET-004", "Generic credential assignment", re.compile(r"(?i)\b(?:api[_-]?(?:key|token)|access[_-]?token|client[_-]?secret|password|passwd|secret|_?auth[_-]?token)\b[\"']?\s*[:=]\s*[\"']?([^\"'\s,;]{8,})"), "high"),
]
PLACEHOLDER_PATTERNS = (
    re.compile(r"(?i)^(?:example|placeholder|changeme|dummy|fake|redacted)$"),
    re.compile(r"(?i)^(?:example|placeholder|changeme|dummy|fake|redacted)[_-].+$"),
    re.compile(r"(?i)^your[_-].+$"),
    re.compile(r"(?i)^replace[_-]?me(?:[-_.].*)?$"),
    re.compile(r"(?i)^test[_-]?only(?:[-_.].*)?$"),
    re.compile(r"(?i)^ASL[_-]TEST[_-]ONLY(?:[_-].*)?$"),
    re.compile(r"(?i)^x{5,}$"),
)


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
        output.message = (
            "Recognized common secret patterns in discovered text assets, including PEM/SSH private-key files. "
            "Binary keystores and custom formats are not decrypted or inspected; matched values are suppressed."
        )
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
    environment_reference = re.fullmatch(
        r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)",
        candidate,
    )
    return (
        bool(environment_reference)
        or len(candidate) < 8
        or any(pattern.fullmatch(candidate) for pattern in PLACEHOLDER_PATTERNS)
        or candidate in {"123456789012", "012345678901"}
    )
