"""Transparent, coverage-aware scoring. Scores are triage aids, not security guarantees."""

from __future__ import annotations

from collections import Counter

CATEGORY_WEIGHTS = {
    "mcp_security": 20.0,
    "agent_permissions": 13.0,
    "secrets_exposure": 12.0,
    "configuration_security": 8.0,
    "dependencies": 10.0,
    "prompt_injection": 12.0,
    "tool_execution": 12.0,
    "skills_supply_chain": 8.0,
    "agent_memory": 5.0,
}
SEVERITY_PENALTIES = {"critical": 35.0, "high": 18.0, "medium": 8.0, "low": 3.0, "info": 0.0, "unknown": 2.0}

CATEGORY_LABELS = {
    "mcp_security": "MCP Tool Security",
    "agent_permissions": "Agent Permissions",
    "secrets_exposure": "Secret Exposure",
    "configuration_security": "Container & Configuration",
    "dependencies": "Dependency Supply Chain",
    "prompt_injection": "Prompt Injection Indicators",
    "tool_execution": "Tool Execution APIs",
    "skills_supply_chain": "Agent Skills Supply Chain",
    "agent_memory": "Agent Memory Controls",
}

CATEGORY_DESCRIPTIONS = {
    "mcp_security": "Review of exported MCP tool definitions, input schemas, server launch commands, and credential handling.",
    "agent_permissions": "Review of declared agent permissions and capability scopes for wildcard or excessive grants.",
    "secrets_exposure": "Detection of embedded private keys, API tokens, passwords, and other credential-like material.",
    "configuration_security": "Review of Dockerfile, Compose, and Kubernetes manifests for insecure container settings.",
    "dependencies": "Inventory of dependency manifests and optional OSV advisory lookup for known vulnerabilities.",
    "prompt_injection": "Scan of prompt-bearing assets for instruction-override and data-exfiltration indicators.",
    "tool_execution": "Detection of dynamic eval, exec, subprocess, and unsafe deserialization API usage.",
    "skills_supply_chain": "Review of Agent Skills metadata and remote code/package installation patterns.",
    "agent_memory": "Review of persistent agent-memory declarations for trust and retention controls.",
}

CATEGORY_REMEDIATION_HINTS = {
    "mcp_security": "Review MCP tool definitions for duplicate names, missing schemas, shell launches, and embedded credentials.",
    "agent_permissions": "Replace wildcard permissions with least-privilege allowlists; constrain sensitive capabilities.",
    "secrets_exposure": "Remove embedded credentials from source control; load secrets from environment or secret manager.",
    "configuration_security": "Pin container images, run as non-root, disable privileged mode, and avoid host socket mounts.",
    "dependencies": "Pin all dependency versions; use lockfiles; query OSV for known-vulnerable exact versions.",
    "prompt_injection": "Isolate untrusted content from system instructions; treat external input as untrusted data.",
    "tool_execution": "Avoid dynamic evaluation and unsafe deserialization; use fixed command arrays and safe serialization.",
    "skills_supply_chain": "Add complete skill metadata; avoid piping remote downloads to a shell; pin artifacts.",
    "agent_memory": "Add retention limits, provenance labels, and access controls to persistent memory configurations.",
}


def _category_status(
    category: str,
    weight: float,
    applicable: bool,
    findings_for_category: list,
    analyzer_status: str = "completed",
) -> dict:
    penalty = sum(SEVERITY_PENALTIES.get(f.severity, 0) for f in findings_for_category)
    if analyzer_status == "error":
        return {
            "name": CATEGORY_LABELS.get(category, category),
            "key": category,
            "weight": weight,
            "status": "error",
            "status_label": "Incomplete",
            "status_explanation": "The analyzer encountered an error. Findings may be partial and this category must not be interpreted as clean.",
            "score": None,
            "finding_count": len(findings_for_category),
            "findings": [f.to_dict() for f in findings_for_category],
            "remediation_hint": CATEGORY_REMEDIATION_HINTS.get(category, ""),
        }
    raw_score = max(0.0, 100.0 - penalty)
    if not applicable:
        return {
            "name": CATEGORY_LABELS.get(category, category),
            "key": category,
            "weight": weight,
            "status": "not_assessed",
            "status_label": "Not assessed",
            "status_explanation": "No applicable assets were discovered for this category. This does not mean the category is safe.",
            "score": None,
            "finding_count": 0,
            "findings": [f.to_dict() for f in findings_for_category],
            "remediation_hint": CATEGORY_REMEDIATION_HINTS.get(category, ""),
        }
    return {
        "name": CATEGORY_LABELS.get(category, category),
        "key": category,
        "weight": weight,
        "status": "assessed",
        "status_label": "Assessed",
        "status_explanation": "Relevant assets were discovered and analyzed.",
        "score": round(raw_score, 1),
        "finding_count": len(findings_for_category),
        "findings": [f.to_dict() for f in findings_for_category],
        "remediation_hint": CATEGORY_REMEDIATION_HINTS.get(category, ""),
    }


def calculate_score(findings, analyzer_status):
    all_weights = dict(CATEGORY_WEIGHTS)
    applicable_weights: dict[str, float] = {}
    analyzer_map: dict[str, dict] = {}
    for item in analyzer_status:
        if item.weight > 0:
            all_weights[item.category] = max(all_weights.get(item.category, 0.0), item.weight)
        analyzer_map[item.category] = {
            "status": item.status,
            "applicable": item.applicable,
            "weight": item.weight,
            "files_examined": item.files_examined,
            "message": item.message,
        }
        if item.status == "completed" and item.applicable and item.weight > 0:
            applicable_weights[item.category] = max(applicable_weights.get(item.category, 0.0), item.weight)

    assessed_weight = sum(applicable_weights.values())
    total_weight = sum(all_weights.values())
    coverage = round((assessed_weight / total_weight) * 100, 1) if total_weight else 0.0

    assessed_findings = [f for f in findings if f.category in applicable_weights]
    findings_by_category: dict[str, list] = {}
    for f in assessed_findings:
        findings_by_category.setdefault(f.category, []).append(f)

    category_details = {}
    category_scores = {}
    for category, weight in applicable_weights.items():
        cat_findings = findings_by_category.get(category, [])
        info = _category_status(category, weight, True, cat_findings)
        category_details[category] = info
        category_scores[category] = info["score"]

    for category, weight in all_weights.items():
        if category not in category_details:
            analyzer_info = analyzer_map.get(category, {})
            applicable = analyzer_info.get("applicable", False)
            cat_findings = [f for f in findings if f.category == category]
            info = _category_status(
                category, weight, applicable, cat_findings,
                analyzer_status=analyzer_info.get("status", "not_assessed"),
            )
            category_details[category] = info

    if assessed_weight:
        weighted = sum(category_scores[key] * weight for key, weight in applicable_weights.items()) / assessed_weight
        score = round(max(0.0, min(100.0, weighted)), 1)
    else:
        score = None
    return {
        "value": score,
        "label": _label(score),
        "coverage_percent": coverage,
        "coverage_status": _coverage_status(coverage),
        "assessed_categories": sorted(applicable_weights),
        "unassessed_categories": sorted(set(all_weights) - set(applicable_weights)),
        "category_scores": category_scores,
        "category_details": category_details,
        "methodology": "Weighted average of applicable analyzer categories only. Fixed severity penalties are applied per finding and capped at zero. Categories not applicable to the discovered project assets are not counted as assessed. This heuristic score is not calibrated to exploitability or incident outcomes.",
        "severity_penalties": dict(SEVERITY_PENALTIES),
        "category_weights": all_weights,
        "coverage_note": (
            "Coverage represents the weighted share of categories for which relevant assets were discovered and analyzed; "
            "it is not line or branch coverage. The numeric score is conditional on assessed categories only and must "
            "always be interpreted together with this coverage status."
        ),
    }


def summarize(findings, statuses):
    counts = Counter(f.severity for f in findings)
    status_counts = Counter(s.status for s in statuses)
    return {
        "total_findings": len(findings),
        "severity_counts": {key: counts.get(key, 0) for key in ("critical", "high", "medium", "low", "info", "unknown")},
        "analyzers": dict(status_counts),
        "applicable_categories": sorted({s.category for s in statuses if s.status == "completed" and s.applicable}),
        "errors": [s.name for s in statuses if s.status == "error"],
    }


def _coverage_status(coverage: float) -> str:
    """Describe how much of the weighted category model was actually assessed."""
    if coverage >= 80.0:
        return "broad"
    if coverage >= 50.0:
        return "partial"
    return "limited"


def _label(score):
    if score is None:
        return "not-assessed"
    if score >= 90:
        return "strong"
    if score >= 75:
        return "good"
    if score >= 55:
        return "needs-attention"
    return "weak"
