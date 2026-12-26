"""Create and verify local integrity baselines for exported MCP tool definitions."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from agentsl.analyzers.mcp import MCP_NAMES, tool_inventory
from agentsl.context import discover_project
from agentsl.io_utils import atomic_write_text
from agentsl.json_utils import strict_json_loads

FORMAT = "agentsl-mcp-tool-baseline-v1"
MAX_BASELINE_BYTES = 5 * 1024 * 1024
MAX_TOOLS = 100_000
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def create_mcp_baseline(target: Path, output: Path) -> Path:
    context = discover_project(target)
    inventory = tool_inventory(context)
    _require_valid_mcp_exports(context, "create an MCP baseline")
    _require_complete_discovery(context, "create an MCP baseline")
    if len(inventory) > MAX_TOOLS:
        raise ValueError(f"MCP tool inventory exceeds {MAX_TOOLS} definitions")
    payload = {
        "format": FORMAT,
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "target": str(context.root),
        "tools": [
            {"source": item["source"], "name": item["name"], "sha256": item["hash"]}
            for item in inventory
        ],
        "note": (
            "Hashes cover each exported tool definition object, including schemas, annotations and descriptions. "
            "They do not prove server code or runtime behavior is unchanged."
        ),
    }
    return atomic_write_text(output, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def verify_mcp_baseline(target: Path, baseline: Path) -> dict:
    try:
        if not baseline.is_file() or baseline.stat().st_size > MAX_BASELINE_BYTES:
            raise ValueError("MCP baseline is missing or exceeds the 5 MB safety limit")
        data = strict_json_loads(baseline.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Could not read MCP baseline ({type(exc).__name__})") from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("tools"), list):
        raise ValueError("Invalid MCP tool baseline format")
    if len(data["tools"]) > MAX_TOOLS:
        raise ValueError(f"MCP baseline exceeds {MAX_TOOLS} definitions")
    expected: dict[tuple[str, str], list[str]] = defaultdict(list)
    for index, item in enumerate(data["tools"]):
        if not isinstance(item, dict):
            raise ValueError(f"MCP baseline tool {index} must be an object")
        source, name, digest = item.get("source"), item.get("name"), item.get("sha256")
        if not isinstance(source, str) or not source or not _is_safe_relative_path(source):
            raise ValueError(f"MCP baseline tool {index} has an invalid source path")
        if not isinstance(name, str) or not name or len(name) > 500:
            raise ValueError(f"MCP baseline tool {index} has an invalid name")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ValueError(f"MCP baseline tool {index} has an invalid SHA-256 digest")
        expected[(source, name)].append(digest)

    context = discover_project(target)
    current: dict[tuple[str, str], list[str]] = defaultdict(list)
    for item in tool_inventory(context):
        current[(item["source"], item["name"])].append(item["hash"])
    _require_valid_mcp_exports(context, "verify an MCP baseline")
    _require_complete_discovery(context, "verify an MCP baseline")

    added: list[dict] = []
    removed: list[dict] = []
    changed: list[dict] = []
    for key in sorted(current.keys() | expected.keys()):
        before, after = Counter(expected.get(key, [])), Counter(current.get(key, []))
        common = before & after
        before.subtract(common)
        after.subtract(common)
        changed_count = min(sum(before.values()), sum(after.values()))
        changed.extend({"source": key[0], "name": key[1]} for _ in range(changed_count))
        removed.extend({"source": key[0], "name": key[1]} for _ in range(sum(before.values()) - changed_count))
        added.extend({"source": key[0], "name": key[1]} for _ in range(sum(after.values()) - changed_count))

    return {
        "baseline": str(baseline),
        "added": added,
        "removed": removed,
        "changed": changed,
        "ok": not (added or removed or changed),
        "note": (
            "Definition drift detected. Review the full changed tool definition and re-approve explicitly; "
            "unchanged hashes do not guarantee unchanged server behavior."
        ),
    }


def _is_safe_relative_path(value: str) -> bool:
    path = PurePosixPath(value.replace("\\", "/"))
    return not path.is_absolute() and ".." not in path.parts and len(value) <= 1000


def _reject_json_constant(value: str):
    raise ValueError(f"Invalid JSON constant: {value}")


def _require_complete_discovery(context, operation: str) -> None:
    """Prevent a partial filesystem inventory from becoming a trusted baseline."""
    problems: list[str] = []
    if context.truncated:
        problems.append("discovery limits were reached")
    if context.errors:
        problems.append("one or more filesystem entries could not be inspected")
    if context.read_error_count:
        problems.append(f"{context.read_error_count} file read error(s) occurred")
    if context.skipped_symlink_count:
        problems.append(f"{context.skipped_symlink_count} symlink(s) were skipped")
    if problems:
        raise ValueError(f"Refusing to {operation}: incomplete project discovery ({'; '.join(problems)})")


def _require_valid_mcp_exports(context, operation: str) -> None:
    """Reject malformed files that are named like MCP configs or tool exports."""
    for path in context.files:
        name = path.name.lower()
        if path.suffix.lower() != ".json" or not (name in MCP_NAMES or "mcp" in name):
            continue
        text = context.read_text(path)
        if text is None:
            continue  # The discovery/read guard below reports this as incomplete.
        try:
            strict_json_loads(text)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ValueError(
                f"Refusing to {operation}: MCP candidate {context.relative(path)} is malformed or ambiguous JSON"
            ) from exc
