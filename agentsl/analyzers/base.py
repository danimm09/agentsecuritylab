"""Analyzer plugin contract and common finding helpers."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from agentsl.context import ProjectContext
from agentsl.models import Finding


@dataclass(slots=True)
class AnalyzerOutput:
    findings: list[Finding] = field(default_factory=list)
    files_examined: int = 0
    message: str = ""
    applicable: bool = False
    errors: list[str] = field(default_factory=list)


class Analyzer(Protocol):
    name: str
    category: str
    weight: float

    def run(self, context: ProjectContext) -> AnalyzerOutput: ...


def make_finding(
    *, rule_id: str, title: str, description: str, severity: str, confidence: str,
    category: str, context: ProjectContext, path: Path | None, line: int | None,
    evidence: str, impact: str, remediation: str, references: list[str] | None = None,
    tags: list[str] | None = None, identity: str | None = None,
) -> Finding:
    rel = context.relative(path) if path else None
    clean_evidence = " ".join(str(evidence).split())[:500]
    # Fingerprints intentionally exclude line numbers: moving code must not make a finding
    # disappear and reappear. Callers may provide a stable identity for repeated instances.
    identity_text = identity if identity is not None else clean_evidence
    normalized_identity = re.sub(r"\s+", " ", str(identity_text)).strip().lower()
    material = f"{rule_id}|{rel or '<project>'}|{normalized_identity}".encode("utf-8", errors="replace")
    fingerprint = hashlib.sha256(material).hexdigest()[:32]
    return Finding(
        rule_id=rule_id, title=title, description=description, severity=severity,
        confidence=confidence, category=category, file_path=rel, line=line,
        evidence=clean_evidence, impact=impact, remediation=remediation,
        references=references or [], fingerprint=fingerprint, tags=tags or [],
    )
