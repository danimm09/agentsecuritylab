"""Review permission declarations only in files that actually contain them."""

from __future__ import annotations

import json
from typing import Any

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext
from agentsl.json_utils import strict_json_loads

CONFIG_NAMES = {"permissions.json", "agent.json", "config.json", "settings.json", "manifest.json", "mcp.json", "mcp_config.json"}
PERMISSION_KEYS = {"permissions", "allowed_tools", "allowlist", "capabilities", "scopes"}
BROAD_TERMS = {"*", "all", "full", "unrestricted", "allowall", "allow_all"}
DANGEROUS_CAPABILITIES = {
    "filesystem": ("filesystem", "fs", "file_access", "read_write_files"),
    "shell": ("shell", "terminal", "command_execution", "exec", "run_command"),
    "network": ("network", "internet", "http", "outbound_network"),
}


class PermissionAnalyzer:
    name = "agent-permissions"
    category = "agent_permissions"
    weight = 13.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        for path in context.files:
            if path.suffix.lower() != ".json" and path.name.lower() not in CONFIG_NAMES:
                continue
            text = context.read_text(path)
            if text is None:
                continue
            try:
                data = strict_json_loads(text)
            except (json.JSONDecodeError, ValueError):
                if path.name.lower() in CONFIG_NAMES:
                    output.files_examined += 1
                    output.applicable = True
                    output.errors.append(f"{context.relative(path)}: strict JSON parsing failed; permission coverage is incomplete.")
                continue
            permission_fields = [(key, value, trail) for key, value, trail in _walk(data)
                                 if str(key).lower().replace("-", "_") in PERMISSION_KEYS]
            if not permission_fields:
                continue
            output.files_examined += 1
            output.applicable = True
            for key, value, trail in permission_fields:
                values = _flatten_values(value)
                broad = [x for x in values if x.lower() in BROAD_TERMS or x in {"*/*", "**"}]
                if broad:
                    output.findings.append(make_finding(
                        rule_id="ASL-AGENT-001", title="Wildcard or unrestricted permission declaration",
                        description="A permission-related field contains a wildcard or unrestricted value.",
                        severity="high", confidence="medium", category=self.category, context=context,
                        path=path, line=_find_line(text, str(key)), evidence=f"field={trail}; broad value detected",
                        impact="The agent may receive capabilities broader than required for its task.",
                        remediation="Replace wildcard scopes with a least-privilege allowlist and separate read from write operations."))
                for index, (group, terms) in enumerate(DANGEROUS_CAPABILITIES.items(), start=2):
                    if any(v.lower().replace("-", "_") in terms for v in values):
                        output.findings.append(make_finding(
                            rule_id=f"ASL-AGENT-00{index}", title=f"Sensitive {group} capability declared",
                            description=f"A permission field explicitly grants a {group} capability.",
                            severity="medium", confidence="medium", category=self.category, context=context,
                            path=path, line=_find_line(text, str(key)), evidence=f"field={trail}; capability={group}",
                            impact="Sensitive capabilities can amplify the impact of prompt injection or compromised tools.",
                            remediation="Constrain the capability, require approval for sensitive actions, and log its use."))
        output.message = "Reviewed JSON files containing recognized permission fields; unrelated JSON files do not count as assessed assets."
        return output


def _walk(value: Any, path: str = "root"):
    if isinstance(value, dict):
        for key, child in value.items():
            next_path = f"{path}.{key}"
            yield key, child, next_path
            yield from _walk(child, next_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk(child, f"{path}[{index}]")


def _flatten_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if isinstance(item, (str, int, float))]
    if isinstance(value, dict):
        return [str(k) for k, v in value.items() if v is True] + [str(v) for v in value.values() if isinstance(v, str)]
    return []


def _find_line(text: str, key: str) -> int | None:
    needle = f'"{key}"'
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return None
