"""Conservative co-location review signals; never infer project-wide attack paths."""

from __future__ import annotations


SIGNAL_RULES = [
    ("ASL-RISK-001", "Untrusted prompt content and dynamic evaluation co-located", {"ASL-PROMPT-001", "ASL-EXEC-001"},
     "An injection-like phrase and a dynamic evaluation API were found in the same file. This is a review lead, not proof that data flows between them.",
     "Trace whether untrusted prompt content can reach the execution sink; remove dynamic evaluation or use a narrow validated interface."),
    ("ASL-RISK-002", "Broad permissions and dynamic evaluation co-located", {"ASL-AGENT-001", "ASL-EXEC-001"},
     "A wildcard permission declaration and dynamic evaluation API occur in the same file. Their runtime relationship has not been established.",
     "Replace wildcard permissions with least-privilege scopes and independently verify execution-time authorization."),
    ("ASL-RISK-003", "MCP shell launch and broad permissions co-located", {"ASL-MCP-002", "ASL-AGENT-001"},
     "A shell-launching MCP configuration and a wildcard permission declaration occur in the same file.",
     "Use fixed executables and argument arrays, narrow capabilities, and require approval for sensitive actions."),
]


def correlate_findings(findings: list) -> list[dict]:
    by_path: dict[str, list] = {}
    for finding in findings:
        if finding.file_path:
            by_path.setdefault(finding.file_path, []).append(finding)
    signals: list[dict] = []
    for path, items in by_path.items():
        rules = {item.rule_id for item in items}
        for signal_id, title, required, rationale, recommendation in SIGNAL_RULES:
            if required.issubset(rules):
                matched = [item for item in items if item.rule_id in required]
                signals.append({
                    "signal_id": signal_id,
                    "title": title,
                    "severity": "medium",
                    "confidence": "low",
                    "file_path": path,
                    "related_fingerprints": sorted({item.fingerprint for item in matched}),
                    "related_rules": sorted(required),
                    "rationale": rationale,
                    "recommendation": recommendation,
                    "disclaimer": "Co-location review signal only. No data flow, exploitability, or causal relationship has been proven.",
                })
    return signals
