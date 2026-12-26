"""Strict JSON parsing helpers for untrusted configuration and report files."""

from __future__ import annotations

import json
from typing import Any, Callable


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def strict_json_loads(text: str | bytes, *, parse_float: Callable[[str], Any] | None = None) -> Any:
    """Parse JSON while rejecting duplicate keys and non-standard constants.

    Python's default decoder accepts duplicate keys (keeping the last value) and
    JavaScript-style NaN/Infinity constants. Both can make security reviews
    ambiguous, so input from projects and report files is parsed strictly.
    """
    kwargs: dict[str, Any] = {
        "object_pairs_hook": _reject_duplicate_keys,
        "parse_constant": _reject_constant,
    }
    if parse_float is not None:
        kwargs["parse_float"] = parse_float
    return json.loads(text, **kwargs)
