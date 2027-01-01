"""Review permission declarations in structured agent configuration files."""

from __future__ import annotations

import json
import re
import tomllib
from typing import Any

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext
from agentsl.json_utils import strict_json_loads

CONFIG_NAMES = {
    "permissions.json", "agent.json", "config.json", "settings.json",
    "manifest.json", "mcp.json", "mcp_config.json",
}
PERMISSION_KEYS = {"permissions", "allowed_tools", "allowlist", "capabilities", "scopes"}
BROAD_TERMS = {"*", "all", "full", "unrestricted", "allowall", "allow_all"}
DANGEROUS_CAPABILITIES = {
    "filesystem": ("filesystem", "fs", "file_access", "read_write_files"),
    "shell": ("shell", "terminal", "command_execution", "exec", "run_command"),
    "network": ("network", "internet", "http", "outbound_network"),
}
CONFIG_NAME_HINTS = ("agent", "permission", "config", "settings", "manifest", "mcp")


class PermissionAnalyzer:
    name = "agent-permissions"
    category = "agent_permissions"
    weight = 13.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        for path in context.files:
            suffix = path.suffix.lower()
            if suffix not in {".json", ".yaml", ".yml", ".toml"}:
                if path.name.lower() not in CONFIG_NAMES:
                    continue
                suffix = ".json"

            text = context.read_text(path)
            if text is None:
                continue

            try:
                data = _parse_permissions_config(text, suffix)
            except (json.JSONDecodeError, tomllib.TOMLDecodeError, ValueError) as exc:
                if _looks_like_permission_config(path, text):
                    output.files_examined += 1
                    output.applicable = True
                    output.errors.append(
                        f"{context.relative(path)}: permission configuration could not be parsed safely "
                        f"({type(exc).__name__}); permission coverage is incomplete."
                    )
                continue

            if data is None:
                # None means YAML was encountered but PyYAML is not installed.
                if _looks_like_permission_config(path, text):
                    output.files_examined += 1
                    output.applicable = True
                    output.errors.append(
                        f"{context.relative(path)}: YAML permission configuration was not analyzed because "
                        "the optional PyYAML dependency is unavailable."
                    )
                continue

            permission_fields = [
                (key, value, trail)
                for key, value, trail in _walk(data)
                if str(key).lower().replace("-", "_") in PERMISSION_KEYS
            ]
            if not permission_fields:
                continue

            output.files_examined += 1
            output.applicable = True
            for key, value, trail in permission_fields:
                values = flatten_permission_values(value)
                broad = [item for item in values if item.lower() in BROAD_TERMS or item in {"*/*", "**"}]
                if broad:
                    output.findings.append(make_finding(
                        rule_id="ASL-AGENT-001",
                        title="Wildcard or unrestricted permission declaration",
                        description="A permission-related field contains a wildcard or unrestricted value.",
                        severity="high", confidence="medium", category=self.category, context=context,
                        path=path, line=_find_line(text, str(key)),
                        evidence=f"field={trail}; broad value detected",
                        impact="The agent may receive capabilities broader than required for its task.",
                        remediation="Replace wildcard scopes with a least-privilege allowlist and separate read from write operations.",
                    ))
                for index, (group, terms) in enumerate(DANGEROUS_CAPABILITIES.items(), start=2):
                    if any(item.lower().replace("-", "_") in terms for item in values):
                        output.findings.append(make_finding(
                            rule_id=f"ASL-AGENT-00{index}",
                            title=f"Sensitive {group} capability declared",
                            description=f"A permission field explicitly grants a {group} capability.",
                            severity="medium", confidence="medium", category=self.category, context=context,
                            path=path, line=_find_line(text, str(key)),
                            evidence=f"field={trail}; capability={group}",
                            impact="Sensitive capabilities can amplify the impact of prompt injection or compromised tools.",
                            remediation="Constrain the capability, require approval for sensitive actions, and log its use.",
                        ))
        output.message = (
            "Reviewed recognized permission declarations in JSON, YAML and TOML. YAML parsing is safe and bounded; "
            "an unavailable or ambiguous parser is reported as incomplete coverage."
        )
        return output


def _parse_permissions_config(text: str, suffix: str):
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
    raise ValueError("Unsupported permission configuration format")


def _looks_like_permission_config(path, text: str) -> bool:
    if path.name.lower() in CONFIG_NAMES or any(token in path.name.lower() for token in CONFIG_NAME_HINTS):
        return True
    return bool(re.search(
        r"(?im)^\s*['\"]?(?:permissions|allowed[-_]tools|allowlist|capabilities|scopes)['\"]?\s*[:=]",
        text,
    ))


def _walk(value: Any, path: str = "root"):
    if isinstance(value, dict):
        for key, child in value.items():
            next_path = f"{path}.{key}"
            yield key, child, next_path
            yield from _walk(child, next_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, f"{path}[{index}]")


def flatten_permission_values(value: Any) -> list[str]:
    """Collect scalar values and nested capability keys from structured declarations."""
    results = []

    def visit(item):
        if isinstance(item, str):
            results.append(item)
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            results.append(str(item))
        elif isinstance(item, dict):
            for key, child in item.items():
                if isinstance(child, (dict, list)) or child is True:
                    results.append(str(key))
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)

    visit(value)
    return results


def _find_line(text: str, key: str) -> int | None:
    pattern = re.compile(rf"(?m)^\s*[\"']?{re.escape(key)}[\"']?\s*[:=]")
    for line_number, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            return line_number
    return None
