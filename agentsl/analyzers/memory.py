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
            if not text:
                continue
            output.files_examined += 1
            try:
                data = _parse_structured(text, suffix)
            except (ValueError, tomllib.TOMLDecodeError):
                if any(token in path.name.lower() for token in ("agent", "memory", "config", "settings")):
                    output.applicable = True
                    output.errors.append(f"{context.relative(path)}: structured configuration could not be parsed safely.")
                continue
            if data is not None:
                memory_entries = [(key, value, trail) for key, value, trail in _walk(data)
                                  if str(key).lower() in MEMORY_MARKERS and isinstance(value, (dict, bool, str))]
                keys = {str(key).lower() for key, _, _ in _walk(data)}
                controls = keys & CONTROL_MARKERS
                persistent = any(
                    value is True or (isinstance(value, dict) and value.get("enabled", True) is not False)
                    for _, value, _ in memory_entries
                )
            elif suffix in {".yaml", ".yml"}:
                memory_entries, persistent, controls = _yaml_memory_signals(text)
            else:
                continue
            if not memory_entries:
                continue
            output.applicable = True
            if persistent and not controls:
                output.findings.append(make_finding(
                    rule_id="ASL-MEMORY-001", title="Persistent agent memory has no visible trust or retention controls",
                    description="A persistent memory configuration is declared, but no recognized retention, provenance, scope or integrity control is visible in the same file.",
                    severity="low", confidence="low", category=self.category, context=context, path=path,
                    line=None, evidence="Persistent memory declaration found; no recognized trust-control fields detected.",
                    impact="Persistent memory can retain untrusted or stale content across sessions and influence later decisions.",
                    remediation="Document and enforce retention limits, provenance labels, tenant/user scope, integrity checks and review/deletion controls.",
                    tags=["agent-memory", "context-poisoning"]))
        output.message = "Reviewed recognized agent-memory declarations in JSON/TOML and conservative YAML indicators; lack of a visible control is a review signal, not proof that runtime controls are missing."
        return output


def _parse_structured(text: str, suffix: str):
    if suffix == ".json":
        return strict_json_loads(text)
    if suffix == ".toml":
        return tomllib.loads(text)
    return None


def _yaml_memory_signals(text: str):
    lines = text.splitlines()
    memory_entries = []
    persistent = False
    for index, line in enumerate(lines):
        match = re.match(
            r"^(\s*)(?:memory|memories|long_term_memory|conversation_memory|vector_store|vectorstore)\s*:\s*(.*?)\s*$",
            line, flags=re.IGNORECASE,
        )
        if not match:
            continue
        memory_entries.append(("memory", match.group(2), f"line:{index + 1}"))
        indent = len(match.group(1))
        inline_value = match.group(2).strip().strip("\"'").lower()
        if inline_value in {"false", "no", "off", "disabled", "null", "~"}:
            continue
        block_lines = []
        for following in lines[index + 1: index + 31]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            block_lines.append(following.lower())
        nearby = "\n".join([inline_value, *block_lines])
        if re.search(r"(?m)^\s*enabled\s*:\s*(?:false|no|off)\b", nearby):
            continue
        if inline_value in {"true", "yes", "on", "enabled"} or not re.search(r"(?m)^\s*enabled\s*:\s*false\b", nearby):
            persistent = True
    controls = set()
    lower = text.lower()
    for key in CONTROL_MARKERS:
        if re.search(rf"(?m)^\s*{re.escape(key)}\s*:", lower):
            controls.add(key)
    return memory_entries, persistent, controls


def _walk(value: Any, path: str = "root"):
    if isinstance(value, dict):
        for key, child in value.items():
            next_path = f"{path}.{key}"
            yield key, child, next_path
            yield from _walk(child, next_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, f"{path}[{index}]")
