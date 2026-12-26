"""Compare normalized JSON audit results by finding fingerprint."""

from __future__ import annotations

from agentsl.models import ScanResult


def compare_results(old: ScanResult, new: ScanResult) -> dict:
    # A partial scan cannot prove that a missing finding was resolved. Refuse
    # the comparison rather than presenting false remediation progress.
    for label, result in (("old", old), ("new", new)):
        state = result.score.get("assessment_state")
        if state is None:
            state = result.summary.get("assessment", {}).get("state", "complete")
        if state != "complete":
            raise ValueError(f"Cannot compare the {label} report: its assessment is {state!r}; rerun a complete scan")

    old_map = {f.fingerprint: f for f in old.findings}
    new_map = {f.fingerprint: f for f in new.findings}
    resolved = [old_map[key] for key in sorted(old_map.keys() - new_map.keys())]
    introduced = [new_map[key] for key in sorted(new_map.keys() - old_map.keys())]
    unchanged = [new_map[key] for key in sorted(old_map.keys() & new_map.keys())]
    return {
        "old_target": old.metadata.target,
        "new_target": new.metadata.target,
        "old_score": old.score.get("value"),
        "new_score": new.score.get("value"),
        "score_delta": _delta(old.score.get("value"), new.score.get("value")),
        "resolved": [f.to_dict() for f in resolved],
        "introduced": [f.to_dict() for f in introduced],
        "unchanged": [f.to_dict() for f in unchanged],
        "counts": {"resolved": len(resolved), "introduced": len(introduced), "unchanged": len(unchanged)},
        "note": "Fingerprints include rule ID, relative path, and stable sanitized evidence identity; line numbers are excluded so moving code alone does not create drift.",
    }


def _delta(old, new):
    if old is None or new is None:
        return None
    return round(new - old, 1)
