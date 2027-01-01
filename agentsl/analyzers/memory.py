"""Identify persistent agent-memory declarations needing explicit trust controls."""

from __future__ import annotations

import re
import tomllib
from typing import Any

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext
from agentsl.json_utils import strict_json_loads

MEMORY_MARKERS = {"memory", "memories", "long_term_memory", "conversation_memory", "vector_store", "vectorstore"}
CONTROL_MARKERS = {"ttl", "retention", "provenance", "source_trust", "access_control", "tenant_scope", "integrity"}
DISABLED_VALUES = {"false", "no", "off", "disabled", "null", "~", "none"}


class MemoryAnalyzer:
    name = "agent-memory-review"
    category = "agent_memory"
    weight = 5.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        for path in context.files:
            suffix = path.suffix.lower()
            if suffix not in {".json", ".toml", ".yaml", ".yml"} or not any(
                token in path.name.lower() for token in ("agent", "memory", "config", "settings")
            ):
                continue
            text = context.read_text(path)
            if text is None:
                continue
            output.files_examined += 1
            try:
                data = _parse_structured(text, suffix)
            except (ValueError, tomllib.TOMLDecodeError):
                output.applicable = True
                output.errors.append(f"{context.relative(path)}: structured configuration could not be parsed safely.")
                continue

            if data is None and suffix in {".yaml", ".yml"}:
                reviews = _yaml_memory_reviews(text)
            else:
                reviews = _memory_reviews(data)

            if not reviews:
                continue
            output.applicable = True
            for line, persistent, has_controls in reviews:
                if persistent and not has_controls:
                    output.findings.append(make_finding(
                        rule_id="ASL-MEMORY-001",
                        title="Persistent agent memory has no visible trust or retention controls",
                        description="A persistent memory declaration has no recognized control in its own object or its immediate containing configuration.",
                        severity="low", confidence="low", category=self.category, context=context, path=path,
                        line=line,
                        evidence="Persistent memory declaration found; no scoped trust-control fields detected.",
                        impact="Persistent memory can retain untrusted or stale content across sessions and influence later decisions.",
                        remediation="Apply retention limits, provenance labels, tenant/user scope, integrity checks and review/deletion controls to this memory store.",
                        tags=["agent-memory", "context-poisoning"],
                    ))
        output.message = (
            "Reviewed recognized agent-memory declarations. Trust controls are scoped to each memory object "
            "or its immediate configuration; YAML without PyYAML uses conservative indentation-based parsing."
        )
        return output


def _parse_structured(text: str, suffix: str):
    if suffix == ".json":
        return strict_json_loads(text)
    if suffix == ".toml":
        return tomllib.loads(text)
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # noqa: F401
        except ImportError:
            return None
        from agentsl.analyzers.configuration import _parse_yaml_documents

        documents = _parse_yaml_documents(text)
        if documents is None:
            raise ValueError("YAML could not be parsed safely")
        return documents
    return None


def _memory_reviews(data: Any):
    reviews = []
    for key, value, trail, parent in _walk_with_parent(data):
        if str(key).lower() not in MEMORY_MARKERS:
            continue
        if not isinstance(value, (dict, bool, str, list)):
            continue
        persistent = _is_persistent(value)
        if not persistent:
            continue
        parent_controls = (
            isinstance(parent, dict)
            and any(str(parent_key).lower().replace("-", "_") in CONTROL_MARKERS for parent_key in parent)
        )
        if isinstance(value, dict):
            has_controls = _contains_control(value) or parent_controls
        else:
            # Scalar declarations and object-valued stores can use direct controls
            # from their immediate configuration. Nested unrelated sections do not count.
            has_controls = parent_controls
        reviews.append((None, persistent, has_controls))
    return reviews


def _walk_with_parent(value: Any, path: str = "root", parent=None, seen=None):
    if seen is None:
        seen = set()
    if isinstance(value, (dict, list)):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
    if isinstance(value, dict):
        for key, child in value.items():
            next_path = f"{path}.{key}"
            yield key, child, next_path, value
            yield from _walk_with_parent(child, next_path, value, seen)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk_with_parent(child, f"{path}[{index}]", value, seen)


def _is_persistent(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        return value.get("enabled", True) is not False
    if isinstance(value, str):
        return value.strip().lower() not in DISABLED_VALUES
    if isinstance(value, list):
        return bool(value)
    return False


def _contains_control(value: Any, seen=None) -> bool:
    if seen is None:
        seen = set()
    if isinstance(value, (dict, list)):
        identity = id(value)
        if identity in seen:
            return False
        seen.add(identity)
    if isinstance(value, dict):
        if any(str(key).lower() in CONTROL_MARKERS for key in value):
            return True
        return any(_contains_control(child, seen) for child in value.values())
    if isinstance(value, list):
        return any(_contains_control(child, seen) for child in value)
    return False


def _yaml_memory_reviews(text: str):
    lines = text.splitlines()
    reviews = []
    for index, line in enumerate(lines):
        match = re.match(
            r"^(\s*)(?:memory|memories|long_term_memory|conversation_memory|vector_store|vectorstore)\s*:\s*(.*?)\s*$",
            line, flags=re.IGNORECASE,
        )
        if not match:
            continue
        indent = len(match.group(1))
        inline = match.group(2).strip().strip("\"'").lower()
        if inline in DISABLED_VALUES:
            continue

        child_lines = []
        sibling_control = False
        disabled_in_object = False
        for following in lines[index + 1:]:
            stripped = following.strip()
            if not stripped or stripped.startswith("#"):
                continue
            current_indent = len(following) - len(following.lstrip())
            if current_indent < indent:
                break
            key_match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:", following)
            if current_indent == indent:
                if key_match and key_match.group(1).lower().replace("-", "_") in CONTROL_MARKERS:
                    sibling_control = True
                    continue
                # A non-control sibling starts another configuration section.
                break
            if current_indent > indent:
                child_lines.append(following)
                if re.match(r"(?i)^\s*enabled\s*:\s*(?:false|no|off)\b", following):
                    disabled_in_object = True

        if disabled_in_object:
            continue
        nested_control = any(
            re.match(r"^\s*(" + "|".join(re.escape(key) for key in CONTROL_MARKERS) + r")\s*:", child, flags=re.IGNORECASE)
            for child in child_lines
        )
        reviews.append((index + 1, True, sibling_control or nested_control))
    return reviews
