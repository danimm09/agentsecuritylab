"""Expiring, reasoned finding suppressions and baseline file support."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path, PurePosixPath

from agentsl.io_utils import atomic_write_text
from agentsl.json_utils import strict_json_loads

MAX_BASELINE_BYTES = 5 * 1024 * 1024
MAX_BASELINE_ENTRIES = 100_000


def load_baseline(path: Path) -> list[dict]:
    try:
        if not path.is_file() or path.stat().st_size > MAX_BASELINE_BYTES:
            raise ValueError("Baseline file is missing or exceeds 5 MB")
        data = strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Could not read AgentSecurityLab baseline ({type(exc).__name__})") from exc
    if not isinstance(data, dict) or data.get("format") != "agentsl-baseline-v1" or not isinstance(data.get("entries"), list):
        raise ValueError("Invalid AgentSecurityLab baseline format")
    if len(data["entries"]) > MAX_BASELINE_ENTRIES:
        raise ValueError("Baseline has too many entries")
    entries = []
    for index, item in enumerate(data["entries"]):
        if not isinstance(item, dict):
            raise ValueError(f"Baseline entry {index} must be an object")
        fingerprint, rule_id, reason, expires = (item.get("fingerprint"), item.get("rule_id"), item.get("reason"), item.get("expires"))
        if not isinstance(fingerprint, str) or not fingerprint or len(fingerprint) > 256:
            raise ValueError(f"Baseline entry {index} requires a valid fingerprint")
        if not isinstance(rule_id, str) or not rule_id or len(rule_id) > 100:
            raise ValueError(f"Baseline entry {index} requires a valid rule_id")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
            raise ValueError(f"Baseline entry {index} requires a reason of 1..1000 characters")
        if not isinstance(expires, str):
            raise ValueError(f"Baseline entry {index} requires an expiry date")
        try:
            date.fromisoformat(expires)
        except ValueError as exc:
            raise ValueError(f"Baseline entry {index} has invalid expiry date") from exc
        path_value = item.get("path")
        if path_value is not None:
            if not isinstance(path_value, str) or not _is_safe_relative_path(path_value):
                raise ValueError(f"Baseline entry {index} has an invalid relative path")
        entries.append({"fingerprint": fingerprint, "rule_id": rule_id, "path": path_value, "reason": reason.strip(), "expires": expires})
    return entries


def apply_suppressions(findings: list, config_entries: list[dict], baseline_entries: list[dict] | None = None):
    active = []
    expired = []
    today = date.today()
    baseline_ids = {id(item) for item in (baseline_entries or [])}
    for item in [*config_entries, *(baseline_entries or [])]:
        if not isinstance(item, dict):
            continue
        expires = item.get("expires")
        if not isinstance(expires, str):
            continue
        try:
            expiry = date.fromisoformat(expires)
        except ValueError:
            continue
        if expiry < today:
            expired.append(item)
            continue
        if str(item.get("reason", "")).strip():
            active.append(item)
    # Index active suppressions by the strongest key available. Baseline files
    # can contain up to 100,000 entries; scanning every suppression for every
    # finding makes a large CI scan quadratic. Keep original indices so the
    # first configured match still wins over later baseline entries.
    by_fingerprint: dict[str, list[tuple[int, dict]]] = {}
    by_rule: dict[str, list[tuple[int, dict]]] = {}
    for index, entry in enumerate(active):
        fingerprint = entry.get("fingerprint")
        rule_id = entry.get("rule_id")
        if isinstance(fingerprint, str) and fingerprint:
            by_fingerprint.setdefault(fingerprint, []).append((index, entry))
        elif isinstance(rule_id, str) and rule_id:
            by_rule.setdefault(rule_id, []).append((index, entry))

    visible, suppressed = [], []
    for finding in findings:
        candidates = by_fingerprint.get(finding.fingerprint, []) + by_rule.get(finding.rule_id, [])
        match = next((entry for _, entry in sorted(candidates, key=lambda pair: pair[0])
                      if _matches(entry, finding)), None)
        if match:
            suppressed.append({
                "finding": finding.to_dict(), "reason": match["reason"], "expires": match["expires"],
                "source": "baseline" if id(match) in baseline_ids else "config",
            })
        else:
            visible.append(finding)
    return visible, suppressed, expired


def _matches(entry: dict, finding) -> bool:
    if entry.get("fingerprint") and entry["fingerprint"] != finding.fingerprint:
        return False
    if entry.get("rule_id") and entry["rule_id"] != finding.rule_id:
        return False
    if entry.get("path") and entry["path"] != finding.file_path:
        return False
    return bool(entry.get("fingerprint") or entry.get("rule_id"))


def write_baseline(result, output: Path, reason: str, expires: str) -> Path:
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise ValueError("A reason of 1..1000 characters is required")
    try:
        expiry = date.fromisoformat(expires)
    except (TypeError, ValueError) as exc:
        raise ValueError("Expiry must use YYYY-MM-DD") from exc
    if expiry < date.today():
        raise ValueError("Expiry must not be in the past")
    payload = {
        "format": "agentsl-baseline-v1",
        "created_at": result.metadata.completed_at,
        "target": result.metadata.target,
        "entries": [
            {"fingerprint": finding.fingerprint, "rule_id": finding.rule_id, "path": finding.file_path,
             "reason": reason.strip(), "expires": expires}
            for finding in result.findings
        ],
        "note": "Baselines suppress matching findings until expiry. Review them regularly; suppression is not remediation.",
    }
    if len(payload["entries"]) > MAX_BASELINE_ENTRIES:
        raise ValueError("Too many findings to baseline")
    return atomic_write_text(output, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def _is_safe_relative_path(value: str) -> bool:
    path = PurePosixPath(value.replace("\\", "/"))
    return bool(value) and not path.is_absolute() and ".." not in path.parts and len(value) <= 1000


def _reject_json_constant(value: str):
    raise ValueError(f"Invalid JSON constant: {value}")
