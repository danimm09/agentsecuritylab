"""Static MCP config and exported tool-definition analysis (no server connection)."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import unicodedata
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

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
HIDDEN_FORMAT_CONTROLS = frozenset(
    [chr(codepoint) for codepoint in range(0x202A, 0x202F)]
    + [chr(codepoint) for codepoint in range(0x2066, 0x206A)]
    + ["\u200b", "\u2060", "\ufeff"]
)
MAX_SCHEMA_DEPTH = 64
MAX_SCHEMA_NODES = 10_000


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
            tools_in_file = extract_tool_definitions(data, allow_top_level=is_named_mcp)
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
                if _launches_shell(command, args):
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-002", title="MCP server launches a shell command",
                        description=f"MCP server '{server_name}' appears to launch a shell interpreter with a command string.",
                        severity="high", confidence="medium", category=self.category, context=context, path=path,
                        line=_line_of(text, '"command"'), evidence=f"server={server_name}; shell interpreter pattern detected",
                        impact="Shell interpretation can turn untrusted configuration or arguments into command execution.",
                        remediation="Prefer a fixed executable and explicit argument list. Validate all inputs and avoid shell interpreters."))
                if _runner_package_is_unpinned(command, args):
                    output.findings.append(make_finding(
                        rule_id="ASL-MCP-003", title="MCP runner may resolve an unpinned package",
                        description=f"MCP server '{server_name}' uses a package runner without an obvious pinned version.",
                        severity="medium", confidence="low", category=self.category, context=context, path=path,
                        line=_line_of(text, '"command"'), evidence=f"server={server_name}; package runner is not visibly pinned",
                        impact="Unpinned package resolution can introduce supply-chain drift between installations.",
                        remediation="Pin the package to a reviewed version or immutable artifact and verify its integrity."))
                url = str(config.get("url", ""))
                try:
                    url_scheme = urlsplit(url).scheme.lower() if url else ""
                except ValueError:
                    output.errors.append(
                        f"{context.relative(path)}: MCP server '{server_name}' has a malformed endpoint URL; endpoint coverage is incomplete."
                    )
                    url_scheme = ""
                if url_scheme == "http":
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
                    normalized_metadata = _normalize_metadata_text(tool)
                    if _has_hidden_format_controls(tool):
                        output.findings.append(make_finding(
                            rule_id="ASL-MCP-014",
                            title="MCP tool metadata contains hidden Unicode formatting controls",
                            description="A tool name, description, annotation or schema contains invisible or bidirectional formatting controls.",
                            severity="medium", confidence="medium", category=self.category, context=context,
                            path=path, line=_line_of(text, '"description"'),
                            evidence="Hidden Unicode formatting control detected; raw metadata omitted.",
                            impact="Invisible formatting can obscure instructions, alter how text is displayed, or make security review inconsistent.",
                            remediation="Inspect the exact code points and remove unnecessary bidi overrides, zero-width spaces or word-joiner characters. Preserve legitimate script-specific characters only when required.",
                            references=["https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html"],
                            tags=["mcp", "tool-poisoning", "unicode"],
                        ))
                    if any(pattern.search(normalized_metadata) for pattern in POISON_PATTERNS):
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
                    normalized_tool_text = re.sub(r"[_-]+", " ", normalized_metadata)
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


def extract_tool_definitions(data: Any, *, allow_top_level: bool = False) -> list[dict]:
    """Recognize MCP tool exports, not arbitrary application JSON fields named tools."""
    candidates: list[Any] = []
    if isinstance(data, dict):
        if allow_top_level and isinstance(data.get("tools"), list):
            candidates.extend(data["tools"])
        is_json_rpc = data.get("jsonrpc") == "2.0"
        if (allow_top_level or is_json_rpc) and isinstance(data.get("result"), dict):
            if isinstance(data["result"].get("tools"), list):
                candidates.extend(data["result"]["tools"])
        if allow_top_level and isinstance(data.get("data"), dict):
            if isinstance(data["data"].get("tools"), list):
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
        is_named_mcp = path.name.lower() in MCP_NAMES or ("mcp" in path.name.lower() and path.suffix.lower() == ".json")
        for tool in extract_tool_definitions(data, allow_top_level=is_named_mcp):
            canonical = json.dumps(tool, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            inventory.append({"source": context.relative(path), "name": tool["name"],
                              "hash": hashlib.sha256(canonical.encode("utf-8")).hexdigest(), "definition": tool})
    return sorted(inventory, key=lambda item: (item["source"], item["name"], item["hash"]))



def _schema_shape_problem(schema: dict) -> str | None:
    """Validate nested JSON Schema 2020-12 keyword structures within fixed budgets.

    This is a bounded structural check, not a complete meta-schema validator.
    Local and remote $ref targets are intentionally not dereferenced.
    """
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return "root type must be object"

    string_keywords = {
        "$schema", "$id", "$ref", "$anchor", "$dynamicRef", "$dynamicAnchor",
        "title", "description", "format", "pattern", "contentEncoding", "contentMediaType",
    }
    integer_keywords = {
        "minLength", "maxLength", "minItems", "maxItems", "minProperties",
        "maxProperties", "minContains", "maxContains",
    }
    number_keywords = {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"}
    boolean_keywords = {"uniqueItems", "deprecated", "readOnly", "writeOnly"}
    schema_map_keywords = {"$defs", "definitions", "properties", "patternProperties", "dependentSchemas"}
    schema_keywords = {
        "additionalProperties", "unevaluatedProperties", "propertyNames", "items",
        "contains", "not", "if", "then", "else", "unevaluatedItems", "contentSchema",
    }
    schema_array_keywords = {"allOf", "anyOf", "oneOf", "prefixItems"}
    known_types = {"object", "array", "string", "number", "integer", "boolean", "null"}
    visited_nodes = 0

    def validate(node, location, depth):
        nonlocal visited_nodes
        visited_nodes += 1
        if visited_nodes > MAX_SCHEMA_NODES:
            return f"schema exceeds the structural validation node budget ({MAX_SCHEMA_NODES})"
        if depth > MAX_SCHEMA_DEPTH:
            return f"schema exceeds the structural validation depth limit ({MAX_SCHEMA_DEPTH})"
        if isinstance(node, bool):
            return None
        if not isinstance(node, dict):
            return f"{location} must be an object or boolean schema"

        for key in string_keywords:
            if key in node and not isinstance(node[key], str):
                return f"{location}.{key} must be a string"
        for key in integer_keywords:
            if key in node and (
                not isinstance(node[key], int) or isinstance(node[key], bool) or node[key] < 0
            ):
                return f"{location}.{key} must be a non-negative integer"
        for key in number_keywords:
            if key in node:
                value = node[key]
                if not isinstance(value, (int, float)) or isinstance(value, bool):
                    return f"{location}.{key} must be a number"
                if key == "multipleOf" and value <= 0:
                    return f"{location}.multipleOf must be greater than zero"
        for key in boolean_keywords:
            if key in node and not isinstance(node[key], bool):
                return f"{location}.{key} must be a boolean"

        if "type" in node:
            value = node["type"]
            types = value if isinstance(value, list) else [value]
            if not types or any(not isinstance(item, str) or item not in known_types for item in types):
                return f"{location}.type contains an invalid JSON Schema type"
            if len(set(types)) != len(types):
                return f"{location}.type contains duplicate types"

        if "required" in node:
            required = node["required"]
            if not isinstance(required, list) or any(not isinstance(item, str) or not item for item in required):
                return f"{location}.required must be an array of non-empty strings"
            if len(set(required)) != len(required):
                return f"{location}.required must not contain duplicates"

        if "enum" in node and (not isinstance(node["enum"], list) or not node["enum"]):
            return f"{location}.enum must be a non-empty array"
        if "examples" in node and not isinstance(node["examples"], list):
            return f"{location}.examples must be an array"

        for key in schema_map_keywords:
            if key not in node:
                continue
            mapping = node[key]
            if not isinstance(mapping, dict):
                return f"{location}.{key} must be an object"
            for child_key, child_schema in mapping.items():
                problem = validate(child_schema, f"{location}.{key}.{child_key}", depth + 1)
                if problem:
                    return problem

        for key in schema_keywords:
            if key in node:
                problem = validate(node[key], f"{location}.{key}", depth + 1)
                if problem:
                    return problem

        for key in schema_array_keywords:
            if key not in node:
                continue
            branches = node[key]
            if not isinstance(branches, list) or not branches:
                return f"{location}.{key} must be a non-empty array of schemas"
            for index, child_schema in enumerate(branches):
                problem = validate(child_schema, f"{location}.{key}[{index}]", depth + 1)
                if problem:
                    return problem

        if "dependentRequired" in node:
            dependencies = node["dependentRequired"]
            if not isinstance(dependencies, dict):
                return f"{location}.dependentRequired must be an object"
            for name, required in dependencies.items():
                if not isinstance(required, list) or any(not isinstance(item, str) or not item for item in required):
                    return f"{location}.dependentRequired.{name} must be an array of non-empty strings"
                if len(set(required)) != len(required):
                    return f"{location}.dependentRequired.{name} must not contain duplicates"

        if "pattern" in node:
            try:
                re.compile(node["pattern"])
            except re.error:
                return f"{location}.pattern is not a valid regular expression"
        if "patternProperties" in node and isinstance(node["patternProperties"], dict):
            for pattern in node["patternProperties"]:
                try:
                    re.compile(pattern)
                except (TypeError, re.error):
                    return f"{location}.patternProperties contains an invalid regular expression"
        return None

    return validate(schema, "$", 0)


def _iter_metadata_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _iter_metadata_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _iter_metadata_strings(child)


def _has_hidden_format_controls(value) -> bool:
    return any(
        character in HIDDEN_FORMAT_CONTROLS
        for item in _iter_metadata_strings(value)
        for character in item
    )


def _normalize_metadata_text(value) -> str:
    """Normalize compatibility forms and remove invisible formatting controls for review rules."""
    strings = []
    for item in _iter_metadata_strings(value):
        cleaned = "".join(
            character for character in item
            if character not in HIDDEN_FORMAT_CONTROLS
        )
        strings.append(unicodedata.normalize("NFKC", cleaned))
    return "\n".join(strings)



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


def _launches_shell(command: Any, args: list[Any]) -> bool:
    """Detect explicit shell-interpreter command mode without substring matching."""
    tokens: list[str] = []
    if isinstance(command, str) and command.strip():
        try:
            tokens.extend(shlex.split(command))
        except ValueError:
            tokens.extend(command.split())
    tokens.extend(str(item) for item in args)

    posix_shells = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish"}
    windows_shells = {"cmd", "cmd.exe"}
    powershells = {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
    for index, token in enumerate(tokens[:-1]):
        executable = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
        option = tokens[index + 1].lower()
        if executable in posix_shells and option.startswith("-") and "c" in option[1:]:
            return True
        if executable in windows_shells and option in {"/c", "/k"}:
            return True
        if executable in powershells and option in {
            "-c", "-command", "-encodedcommand", "-enc", "-e",
        }:
            return True
    return False


def _runner_package_is_unpinned(command: Any, args: list[Any]) -> bool:
    """Return True when a recognized package runner has no exact package version."""
    raw_tokens: list[str] = []
    if isinstance(command, str) and command.strip():
        try:
            raw_tokens.extend(shlex.split(command))
        except ValueError:
            raw_tokens.extend(command.split())
    raw_tokens.extend(str(item) for item in args)
    if not raw_tokens:
        return False

    runner_index = None
    runner = None
    for index, token in enumerate(raw_tokens):
        executable = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
        runner_name = executable.rsplit(".", 1)[0] if "." in executable else executable
        if runner_name in {"npx", "pnpm", "bunx", "uvx"}:
            runner_index, runner = index, runner_name
            break
    if runner_index is None:
        return False

    index = runner_index + 1
    if runner in {"pnpm", "pnpm.cmd"}:
        if index >= len(raw_tokens) or raw_tokens[index].lower() != "dlx":
            return False
        index += 1

    package_spec = None
    value_options = {"--package", "-p", "--from"}
    while index < len(raw_tokens):
        token = raw_tokens[index]
        if token in value_options:
            index += 1
            if index < len(raw_tokens):
                package_spec = raw_tokens[index]
            break
        if token.startswith("--package=") or token.startswith("--from="):
            package_spec = token.split("=", 1)[1]
            break
        if token in {"-y", "--yes", "--quiet", "-q", "--silent", "--no"}:
            index += 1
            continue
        if token.startswith("-"):
            index += 1
            continue
        package_spec = token
        break

    if not package_spec:
        return True
    spec = package_spec.strip().strip("'\"")
    if runner == "uvx":
        match = re.fullmatch(r"[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==([0-9]+(?:\.[0-9]+){1,2}(?:[-+][A-Za-z0-9.-]+)?)", spec)
        return match is None

    # A scoped npm package starts with @scope/name. Only a second @ after the
    # slash can introduce a version; the scope marker alone is not a pin.
    version_marker = spec.rfind("@")
    if spec.startswith("@"):
        slash = spec.find("/")
        has_version = slash >= 0 and version_marker > slash
    else:
        has_version = version_marker > 0
    if not has_version:
        return True
    version = spec[version_marker + 1:]
    return re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", version) is None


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
