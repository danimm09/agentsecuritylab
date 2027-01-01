"""Fail-closed, report-level policy gates for CI and local automation."""

from __future__ import annotations

import math
import os
import stat
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

from agentsl.models import ScanResult
from agentsl.rules import RULE_BY_ID

MAX_POLICY_BYTES = 64 * 1024
FAIL_LEVELS = ("critical", "high", "medium", "low", "never")
SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": -1,
}


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    fail_on: str = "never"
    minimum_coverage: float = 0.0
    require_complete: bool = True
    deny_rules: tuple[str, ...] = ()
    max_findings: int | None = None
    max_suppressed_findings: int | None = None

    def to_dict(self) -> dict:
        value = asdict(self)
        value["deny_rules"] = list(self.deny_rules)
        return value


def load_policy(path: Path | None = None) -> PolicyConfig:
    """Load a bounded, non-symlink TOML policy file or return safe defaults."""
    if path is None:
        return PolicyConfig()

    raw = _read_policy_file(path)
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Could not parse policy file ({type(exc).__name__})") from exc

    if not isinstance(data, dict) or set(data) - {"policy"}:
        raise ValueError("Policy file may contain only a [policy] table")
    table = data.get("policy", {})
    if not isinstance(table, dict):
        raise ValueError("[policy] must be a TOML table")

    allowed_keys = {
        "fail_on", "minimum_coverage", "require_complete", "deny_rules",
        "max_findings", "max_suppressed_findings",
    }
    unknown_keys = sorted(set(table) - allowed_keys)
    if unknown_keys:
        raise ValueError(f"Unknown policy setting(s): {', '.join(unknown_keys)}")

    fail_on = table.get("fail_on", "never")
    if not isinstance(fail_on, str) or fail_on not in FAIL_LEVELS:
        raise ValueError(f"policy.fail_on must be one of: {', '.join(FAIL_LEVELS)}")

    minimum_coverage = table.get("minimum_coverage", 0.0)
    if (
        not isinstance(minimum_coverage, (int, float))
        or isinstance(minimum_coverage, bool)
        or not math.isfinite(minimum_coverage)
        or not 0 <= minimum_coverage <= 100
    ):
        raise ValueError("policy.minimum_coverage must be a finite number between 0 and 100")

    require_complete = table.get("require_complete", True)
    if not isinstance(require_complete, bool):
        raise ValueError("policy.require_complete must be a boolean")

    deny_rules = table.get("deny_rules", [])
    if (
        not isinstance(deny_rules, list)
        or any(not isinstance(rule, str) or not rule for rule in deny_rules)
    ):
        raise ValueError("policy.deny_rules must be an array of non-empty rule IDs")
    if len(set(deny_rules)) != len(deny_rules):
        raise ValueError("policy.deny_rules must not contain duplicates")
    unknown_rules = sorted(set(deny_rules) - set(RULE_BY_ID))
    if unknown_rules:
        raise ValueError(f"policy.deny_rules contains unknown rule ID(s): {', '.join(unknown_rules)}")

    max_findings = table.get("max_findings")
    if max_findings is not None and (
        not isinstance(max_findings, int) or isinstance(max_findings, bool) or max_findings < 0
    ):
        raise ValueError("policy.max_findings must be a non-negative integer")

    max_suppressed_findings = table.get("max_suppressed_findings")
    if max_suppressed_findings is not None and (
        not isinstance(max_suppressed_findings, int)
        or isinstance(max_suppressed_findings, bool)
        or max_suppressed_findings < 0
    ):
        raise ValueError("policy.max_suppressed_findings must be a non-negative integer")

    return PolicyConfig(
        fail_on=fail_on,
        minimum_coverage=float(minimum_coverage),
        require_complete=require_complete,
        deny_rules=tuple(deny_rules),
        max_findings=max_findings,
        max_suppressed_findings=max_suppressed_findings,
    )


def evaluate_policy(result: ScanResult, policy: PolicyConfig) -> dict:
    """Evaluate visible findings and assessment coverage against a policy.

    Suppressed findings are excluded because they are intentionally absent from
    result.findings; their reasons and expiry remain visible in the report.
    """
    findings = result.findings
    violations: list[dict] = []
    checks: dict[str, dict] = {}

    severity_matches = []
    if policy.fail_on != "never":
        threshold = SEVERITY_ORDER[policy.fail_on]
        severity_matches = [
            finding for finding in findings
            if SEVERITY_ORDER.get(finding.severity, SEVERITY_ORDER["unknown"]) <= threshold
        ]
    checks["severity_threshold"] = {
        "passed": not severity_matches,
        "fail_on": policy.fail_on,
        "matched_findings": len(severity_matches),
    }
    if severity_matches:
        violations.append({
            "code": "severity_threshold",
            "message": f"{len(severity_matches)} visible finding(s) meet or exceed the {policy.fail_on} severity threshold.",
            "rule_ids": sorted({finding.rule_id for finding in severity_matches}),
        })

    assessment_state = result.score.get("assessment_state", "incomplete")
    complete = assessment_state == "complete"
    checks["complete_assessment"] = {
        "passed": complete or not policy.require_complete,
        "required": policy.require_complete,
        "state": assessment_state,
    }
    if policy.require_complete and not complete:
        violations.append({
            "code": "incomplete_assessment",
            "message": "The scan report is incomplete; the policy requires a complete assessment.",
        })

    coverage = result.score.get("coverage_percent")
    valid_coverage = (
        isinstance(coverage, (int, float))
        and not isinstance(coverage, bool)
        and math.isfinite(coverage)
        and 0 <= coverage <= 100
    )
    coverage_passed = valid_coverage and coverage >= policy.minimum_coverage
    checks["minimum_coverage"] = {
        "passed": bool(coverage_passed),
        "required": policy.minimum_coverage,
        "actual": coverage if valid_coverage else None,
    }
    if not coverage_passed:
        violations.append({
            "code": "minimum_coverage",
            "message": (
                f"Scan coverage is {coverage}% and does not meet the minimum of "
                f"{policy.minimum_coverage}%."
                if valid_coverage
                else "Scan report does not contain a valid coverage percentage."
            ),
        })

    denied = sorted({
        finding.rule_id for finding in findings
        if finding.rule_id in set(policy.deny_rules)
    })
    checks["denied_rules"] = {
        "passed": not denied,
        "configured": list(policy.deny_rules),
        "matched": denied,
    }
    if denied:
        violations.append({
            "code": "denied_rules",
            "message": "One or more explicitly denied rules are present in visible findings.",
            "rule_ids": denied,
        })

    count_passed = policy.max_findings is None or len(findings) <= policy.max_findings
    checks["maximum_findings"] = {
        "passed": count_passed,
        "maximum": policy.max_findings,
        "actual": len(findings),
    }
    if not count_passed:
        violations.append({
            "code": "maximum_findings",
            "message": f"Report contains {len(findings)} visible finding(s), above the maximum of {policy.max_findings}.",
        })

    suppressed_count = len(result.suppressed_findings)
    suppressed_passed = (
        policy.max_suppressed_findings is None
        or suppressed_count <= policy.max_suppressed_findings
    )
    checks["maximum_suppressed_findings"] = {
        "passed": suppressed_passed,
        "maximum": policy.max_suppressed_findings,
        "actual": suppressed_count,
    }
    if not suppressed_passed:
        violations.append({
            "code": "maximum_suppressed_findings",
            "message": (
                f"Report contains {suppressed_count} suppressed finding(s), above the maximum of "
                f"{policy.max_suppressed_findings}."
            ),
        })

    return {
        "ok": not violations,
        "policy": policy.to_dict(),
        "assessment": {
            "state": assessment_state,
            "coverage_percent": coverage if valid_coverage else None,
            "visible_findings": len(findings),
            "suppressed_findings": len(result.suppressed_findings),
        },
        "checks": checks,
        "violations": violations,
        "limitations": (
            "A passing policy gate is an acceptance decision over this report, not a proof of security. "
            "Only visible findings are evaluated; suppressed findings retain their separate reason and expiry."
        ),
    }


def _read_policy_file(path: Path) -> str:
    try:
        before = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise ValueError("Policy file could not be inspected") from exc
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("Policy file must be a regular, non-symlink file")
    if before.st_size > MAX_POLICY_BYTES:
        raise ValueError("Policy file exceeds the 64 KB size limit")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError("Policy file is not a regular file")
            if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError("Policy file changed while it was being opened")
            if opened.st_size > MAX_POLICY_BYTES:
                raise ValueError("Policy file exceeds the 64 KB size limit")
            raw = os.read(descriptor, MAX_POLICY_BYTES + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ValueError("Policy file could not be read safely") from exc

    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError("Policy file exceeds the 64 KB size limit")
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("Policy file must be UTF-8 encoded") from exc
