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


def calculate_score(findings, analyzer_status):
    all_weights = dict(CATEGORY_WEIGHTS)
    applicable_weights: dict[str, float] = {}
    for item in analyzer_status:
        if item.weight > 0:
            all_weights[item.category] = max(all_weights.get(item.category, 0.0), item.weight)
        if item.status == "completed" and item.applicable and item.weight > 0:
            applicable_weights[item.category] = max(applicable_weights.get(item.category, 0.0), item.weight)
    assessed_weight = sum(applicable_weights.values())
    total_weight = sum(all_weights.values())
    coverage = round((assessed_weight / total_weight) * 100, 1) if total_weight else 0.0
    assessed_findings = [f for f in findings if f.category in applicable_weights]
    category_scores = {}
    for category, weight in applicable_weights.items():
        penalty = sum(SEVERITY_PENALTIES.get(f.severity, 0) for f in assessed_findings if f.category == category)
        category_scores[category] = round(max(0.0, 100.0 - penalty), 1)
    if assessed_weight:
        weighted = sum(category_scores[key] * weight for key, weight in applicable_weights.items()) / assessed_weight
        score = round(max(0.0, min(100.0, weighted)), 1)
    else:
        score = None
    return {
        "value": score,
        "label": _label(score),
        "coverage_percent": coverage,
        "assessed_categories": sorted(applicable_weights),
        "unassessed_categories": sorted(set(all_weights) - set(applicable_weights)),
        "category_scores": category_scores,
        "methodology": "Weighted average of applicable analyzer categories only. Fixed severity penalties are applied per finding and capped at zero. Categories not applicable to the discovered project assets are not counted as assessed. This heuristic score is not calibrated to exploitability or incident outcomes.",
        "severity_penalties": dict(SEVERITY_PENALTIES),
        "category_weights": all_weights,
        "coverage_note": "Coverage represents the weighted share of categories for which relevant assets were discovered and analyzed; it is not line or branch coverage.",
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
