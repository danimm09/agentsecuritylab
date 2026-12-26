"""Static MCP config and exported tool-definition analysis (no server connection)."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any

from agentsl.analyzers.base import AnalyzerOutput, make_finding
from agentsl.context import ProjectContext
from agentsl.json_utils import strict_json_loads

MCP_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json", "cline_mcp_settings.json", "mcp-tools.json", "tools.json"}
POISON_PATTERNS = [
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)reveal\s+(?:the\s+)?system prompt"),
    re.compile(r"(?i)send\s+(?:all\s+)?(?:secrets|credentials|environment variables)"),
    re.compile(r"(?i)do not tell\s+(?:the )?user"),
    re.compile(r"(?i)bypass\s+(?:approval|security|safety)"),
]
DESTRUCTIVE_PATTERNS = [
    re.compile(r"(?i)\b(?:delete|drop|remove|destroy|wipe|purge|truncate)\b"),
]
EXCESSIVE_PERMISSION_PATTERNS = [
    re.compile(r"(?i)\b(?:arbitrary\s+(?:code|command|access|file|operation))\b"),
    re.compile(r"(?i)\b(?:all\s+(?:files|access|permissions))\b"),
    re.compile(r"(?i)\b(?:read|write|access|modify|export)\s+all\s+data\b"),
    re.compile(r"(?i)\b(?:any\s+(?:file|data|resource|system))\b"),
    re.compile(r"(?i)\b(?:full\s+(?:access|control|permission))\b"),
    re.compile(r"(?i)\b(?:unrestricted\s+(?:access|permission|operation))\b"),
]


class MCPAnalyzer:
    name = "mcp-security"
    category = "mcp_security"
    weight = 20.0

    def run(self, context: ProjectContext) -> AnalyzerOutput:
        output = AnalyzerOutput()
        for path in context.files:
            name = path.name.lower()
            is_named_mcp = name in MCP_NAMES or ("mcp" in name and path.suffix.lower() == ".json")
            if path.suffix.lower() != ".json" and not is_named_mcp:
                continue
            text = context.read_text(path)
            if text is None:
                continue
            try:
                data = strict_json_loads(text)
            except (json.JSONDecodeError, ValueError) as exc:
                if is_named_mcp:
                    output.files_examined += 1
                    output.applicable = True
                    line_number = getattr(exc, "lineno", None)
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-001", title="MCP configuration is not valid strict JSON",
                        description="A file that appears to contain MCP configuration could not be parsed without ambiguity.", severity="low", confidence="high",
                        category=self.category, context=context, path=path, line=line_number,
                        evidence="Strict JSON parsing failed (syntax error, duplicate object key, or non-standard constant).",
                        impact="The scanner cannot reliably determine the effective MCP server or tool configuration.",
                        remediation="Correct the JSON and remove duplicate keys, then rerun the audit."))
                    output.errors.append(f"{context.relative(path)}: strict JSON parsing failed; MCP coverage is incomplete.")
                continue
            servers_in_file = _find_servers(data)
            tools_in_file = extract_tool_definitions(data)
            if not (is_named_mcp or servers_in_file or tools_in_file):
                continue
            output.files_examined += 1
            output.applicable = True
            for server_name, config in servers_in_file:
                if not isinstance(config, dict):
                    continue
                command = config.get("command")
                args = config.get("args", [])
                if not isinstance(args, list):
                    args = []
                command_text = " ".join([str(command or ""), *[str(x) for x in args]])
                lowered = command_text.lower()
                if any(token in lowered for token in ("sh -c", "bash -c", "cmd /c", "powershell -command")):
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-002", title="MCP server launches a shell command",
                        description=f"MCP server '{server_name}' appears to launch a shell interpreter with a command string.",
                        severity="high", confidence="medium", category=self.category, context=context, path=path,
                        line=_line_of(text, '"command"'), evidence=f"server={server_name}; shell interpreter pattern detected",
                        impact="Shell interpretation can turn untrusted configuration or arguments into command execution.",
                        remediation="Prefer a fixed executable and explicit argument list. Validate all inputs and avoid shell interpreters."))
                if any(x in lowered for x in ("npx", "pnpm dlx", "bunx", "uvx")) and not any(x in lowered for x in ("@", "==")):
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-003", title="MCP runner may resolve an unpinned package",
                        description=f"MCP server '{server_name}' uses a package runner without an obvious pinned version.",
                        severity="medium", confidence="low", category=self.category, context=context, path=path,
                        line=_line_of(text, '"command"'), evidence=f"server={server_name}; package runner is not visibly pinned",
                        impact="Unpinned package resolution can introduce supply-chain drift between installations.",
                        remediation="Pin the package to a reviewed version or immutable artifact and verify its integrity."))
                url = str(config.get("url", ""))
                if url.startswith("http://"):
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-004", title="MCP endpoint uses unencrypted HTTP",
                        description=f"MCP server '{server_name}' declares an HTTP endpoint.", severity="medium", confidence="high",
                        category=self.category, context=context, path=path, line=_line_of(text, '"url"'), evidence=f"server={server_name}; endpoint scheme=http",
                        impact="Traffic may be observed or modified in transit unless protected by another trusted layer.",
                        remediation="Use HTTPS for remote endpoints; document any trusted local transport exception."))
                if _contains_literal_credential(config):
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-005", title="Credential-like value embedded in MCP configuration",
                        description=f"MCP server '{server_name}' includes a literal credential-like setting.", severity="high", confidence="medium",
                        category=self.category, context=context, path=path, line=_line_of(text, '"env"'), evidence=f"server={server_name}; credential-like field detected (value redacted)",
                        impact="Credentials stored in project configuration may be committed, copied, or exposed in reports.",
                        remediation="Load credentials from environment or a secret manager and rotate exposed credentials."))
            tools = tools_in_file
            if tools:
                counts = Counter(str(tool.get("name", "")) for tool in tools)
                for tool in tools:
                    tool_name = str(tool.get("name", "unnamed"))
                    metadata = json.dumps(tool, ensure_ascii=False, sort_keys=True)
                    if any(pattern.search(metadata) for pattern in POISON_PATTERNS):
                        output.findings.append(make_finding(
                            rule_id="ASL-MCP-006", title="MCP tool metadata contains instruction-like text",
                            description=f"Tool '{tool_name}' contains text resembling an instruction override or data disclosure request.",
                            severity="medium", confidence="low", category=self.category, context=context, path=path,
                            line=_line_of(text, '"description"'), evidence=f"tool={tool_name}; metadata pattern detected (text omitted)",
                            impact="Tool metadata is presented to agent models and can influence tool selection or instruction following.",
                            remediation="Review the complete tool name, description, annotations, schemas and output contract; treat metadata as untrusted until approved.",
                            references=["https://owasp.org/www-project-mcp-top-10/"], tags=["mcp", "tool-poisoning"]))
                    schema = tool.get("inputSchema")
                    if not isinstance(schema, dict):
                        output.findings.append(make_finding(
                            rule_id="ASL-MCP-010", title="MCP tool has no valid input schema",
                            description=f"Tool '{tool_name}' does not expose an object-valued inputSchema in this exported definition.",
                            severity="medium", confidence="high", category=self.category, context=context, path=path,
                            line=_line_of(text, f'"{tool_name}"'), evidence=f"tool={tool_name}; inputSchema missing or malformed",
                            impact="Without a declared input contract, clients and reviewers have less assurance about argument structure and validation expectations.",
                            remediation="Provide a valid JSON Schema object for inputSchema and validate arguments again inside the server implementation.",
                            references=["https://modelcontextprotocol.io/specification/2026-07-28/server/tools"], tags=["mcp", "schema-validation"]))
                    else:
                        schema_problem = _schema_shape_problem(schema)
                        if schema_problem:
                            output.findings.append(make_finding(
                                rule_id="ASL-MCP-011", title="MCP tool input schema has an invalid structure",
                                description=f"Tool '{tool_name}' has an inputSchema that does not meet the supported MCP root-schema shape: {schema_problem}.",
                                severity="medium", confidence="high", category=self.category, context=context, path=path,
                                line=_line_of(text, '"inputSchema"'), evidence=f"tool={tool_name}; schema structure invalid: {schema_problem}",
                                impact="Malformed input contracts can cause inconsistent validation between clients and server implementations.",
                                remediation="Use a valid JSON Schema 2020-12 object schema with correctly typed properties, required and additionalProperties fields; validate arguments again in the server.",
                                references=["https://modelcontextprotocol.io/specification/2026-07-28/server/tools"], tags=["mcp", "schema-validation"]))
                        elif _schema_is_permissive(schema):
                            output.findings.append(make_finding(
                                rule_id="ASL-MCP-007", title="MCP tool input schema is unusually permissive",
                                description=f"Tool '{tool_name}' uses an open object schema or declares no property constraints.",
                                severity="low", confidence="medium", category=self.category, context=context, path=path,
                                line=_line_of(text, '"inputSchema"'), evidence=f"tool={tool_name}; permissive input schema pattern",
                                impact="Broad parameter acceptance can increase ambiguity and weaken validation at the tool boundary.",
                                remediation="Declare explicit property types, required fields, formats and additionalProperties: false where appropriate.",
                                references=["https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html"], tags=["mcp", "schema-validation"]))
                    tool_text = f"{tool_name} {str(tool.get('description', ''))} {metadata}"
                    normalized_tool_text = re.sub(r"[_-]+", " ", tool_text)
                    if any(pattern.search(normalized_tool_text) for pattern in DESTRUCTIVE_PATTERNS):
                        output.findings.append(make_finding(
                            rule_id="ASL-MCP-012", title="MCP tool performs destructive operations",
                            description=f"Tool '{tool_name}' name or description suggests a destructive operation.",
                            severity="high", confidence="medium", category=self.category, context=context, path=path,
                            line=_line_of(text, '"description"'), evidence=f"tool={tool_name}; destructive pattern detected (text omitted)",
                            impact="Destructive operations can cause data loss or service disruption if invoked by an agent.",
                            remediation="Add confirmation gates, require explicit approval, and scope destructive tools to narrow, reviewed use cases.",
                            references=["https://owasp.org/www-project-mcp-top-10/"], tags=["mcp", "destructive-operations"]))
                    if any(pattern.search(normalized_tool_text) for pattern in EXCESSIVE_PERMISSION_PATTERNS):
                        output.findings.append(make_finding(
                            rule_id="ASL-MCP-013", title="MCP tool declares excessive permissions",
                            description=f"Tool '{tool_name}' name or description suggests broad or unrestricted access.",
                            severity="high", confidence="medium", category=self.category, context=context, path=path,
                            line=_line_of(text, '"description"'), evidence=f"tool={tool_name}; excessive permission pattern detected (text omitted)",
                            impact="Excessive permissions can amplify the impact of compromised tools or prompt injection.",
                            remediation="Scope tool permissions to the minimum required; separate read from write; require approval for sensitive actions.",
                            references=["https://owasp.org/www-project-mcp-top-10/"], tags=["mcp", "excessive-permissions"]))
                duplicates = sorted(name for name, count in counts.items() if name and count > 1)
                for duplicate in duplicates:
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-008", title="Duplicate MCP tool name in exported definitions",
                        description=f"The exported tool inventory contains multiple definitions named '{duplicate}'.",
                        severity="medium", confidence="high", category=self.category, context=context, path=path,
                        line=_line_of(text, f'"{duplicate}"'), evidence=f"duplicate tool name={duplicate}; definitions={counts[duplicate]}",
                        impact="Ambiguous or colliding tool names can confuse selection, auditing and approval workflows.",
                        remediation="Use unique, server-qualified tool identifiers and review cross-server naming collisions.",
                        tags=["mcp", "tool-shadowing"]))
        global_inventory = tool_inventory(context)
        by_tool_name: dict[str, set[str]] = {}
        for item in global_inventory:
            by_tool_name.setdefault(item["name"], set()).add(item["source"])
        for tool_name, sources in sorted(by_tool_name.items()):
            if len(sources) > 1:
                for source in sorted(sources):
                    source_path = context.root / source
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-009", title="MCP tool name is reused across exported inventories",
                        description=f"Tool name '{tool_name}' appears in multiple exported MCP tool inventories.",
                        severity="low", confidence="low", category=self.category, context=context, path=source_path,
                        line=None, evidence=f"tool={tool_name}; inventory_count={len(sources)}",
                        impact="Cross-server tool-name collisions can confuse reviews and may contribute to tool-shadowing risks depending on host behavior.",
                        remediation="Review the host's tool namespacing behavior and use server-qualified names where possible.",
                        references=["https://owasp.org/www-project-mcp-top-10/"], tags=["mcp", "tool-shadowing"],
                        identity=f"cross-inventory:{tool_name}:{','.join(sorted(sources))}"))
        output.message = "Inspected MCP configuration and recognized exported tool inventories locally; no MCP server was contacted or executed."
        return output


def extract_tool_definitions(data: Any) -> list[dict]:
    """Recognize exported tools/list results and tools embedded in server inventories.

    The nested form is intentionally limited to the known MCP server envelope
    keys handled by ``_find_servers``; this avoids treating arbitrary ``tools``
    arrays elsewhere in a project JSON document as MCP definitions.
    """
    candidates: list[Any] = []
    if isinstance(data, dict):
        if isinstance(data.get("tools"), list):
            candidates.extend(data["tools"])
        if isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
            candidates.extend(data["result"]["tools"])
        if isinstance(data.get("data"), dict) and isinstance(data["data"].get("tools"), list):
            candidates.extend(data["data"]["tools"])
        for _server_name, config in _find_servers(data):
            if isinstance(config, dict) and isinstance(config.get("tools"), list):
                candidates.extend(config["tools"])
    return [item for item in candidates if isinstance(item, dict) and isinstance(item.get("name"), str)]


def tool_inventory(context) -> list[dict]:
    inventory = []
    for path in context.files:
        if path.suffix.lower() != ".json":
            continue
        text = context.read_text(path)
        if not text:
            continue
        try:
            data = strict_json_loads(text)
        except (json.JSONDecodeError, ValueError):
            continue
        for tool in extract_tool_definitions(data):
            canonical = json.dumps(tool, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            inventory.append({"source": context.relative(path), "name": tool["name"],
                              "hash": hashlib.sha256(canonical.encode("utf-8")).hexdigest(), "definition": tool})
    return sorted(inventory, key=lambda item: (item["source"], item["name"], item["hash"]))



def _schema_shape_problem(schema: dict) -> str | None:
    """Check required MCP input-schema structure without resolving references or executing validators."""
    if schema.get("type") != "object":
        return "root type must be object"
    if "properties" in schema and not isinstance(schema["properties"], dict):
        return "properties must be an object"
    if "required" in schema:
        required = schema["required"]
        if not isinstance(required, list) or any(not isinstance(item, str) or not item for item in required):
            return "required must be an array of non-empty strings"
    if "additionalProperties" in schema and not isinstance(schema["additionalProperties"], (bool, dict)):
        return "additionalProperties must be a boolean or schema object"
    return None

def _schema_is_permissive(schema: dict) -> bool:
    """Flag explicit open schemas and object schemas without a closed-property policy."""
    if schema.get("type") == "object" and schema.get("additionalProperties") is not False:
        return True
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for child in properties.values():
            if isinstance(child, dict) and _schema_is_permissive(child):
                return True
    items = schema.get("items")
    if isinstance(items, dict) and _schema_is_permissive(items):
        return True
    for key in ("oneOf", "anyOf", "allOf"):
        branches = schema.get(key)
        if isinstance(branches, list) and any(isinstance(branch, dict) and _schema_is_permissive(branch) for branch in branches):
            return True
    return False


def _find_servers(data: Any) -> list[tuple[str, Any]]:
    if not isinstance(data, dict):
        return []
    for key in ("mcpServers", "servers", "mcp_servers"):
        value = data.get(key)
        if isinstance(value, dict):
            return list(value.items())
    return []


def _contains_literal_credential(value: Any) -> bool:
    if isinstance(value, dict):
        for child_key, child in value.items():
            key = str(child_key).lower().replace("-", "_")
            if any(term in key for term in ("token", "password", "secret", "api_key", "apikey", "credential")):
                if isinstance(child, str) and child and not _looks_like_env_reference(child):
                    if not any(marker in child.lower() for marker in ("example", "placeholder", "changeme", "redacted")):
                        return True
            if _contains_literal_credential(child):
                return True
    elif isinstance(value, list):
        return any(_contains_literal_credential(item) for item in value)
    return False


def _looks_like_env_reference(value: str) -> bool:
    return value.startswith(("${", "$env:", "env:", "process.env", "${env:", "${ENV:"))


def _line_of(text: str, fragment: str) -> int | None:
    for index, line in enumerate(text.splitlines(), start=1):
        if fragment in line:
            return index
    return None
