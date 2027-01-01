"""Build a conservative, source-linked inventory (never infer runtime reachability)."""

from __future__ import annotations

import json

from agentsl.analyzers.mcp import extract_tool_definitions
from agentsl.json_utils import strict_json_loads

PERMISSION_KEYS = {"permissions", "allowed_tools", "allowlist", "capabilities", "scopes"}
MCP_FILENAMES = {
    "mcp.json", "mcp_config.json", "claude_desktop_config.json",
    "cline_mcp_settings.json", "mcp-tools.json", "tools.json",
}


def build_capability_graph(context) -> dict:
    nodes: list[dict] = []
    edges: list[dict] = []
    seen: set[str] = set()

    def add_node(node_id: str, kind: str, label: str, source: str | None = None, attributes: dict | None = None):
        if node_id not in seen:
            seen.add(node_id)
            nodes.append({"id": node_id, "type": kind, "label": label[:160], "source": source, "attributes": attributes or {}})

    for path in context.files:
        rel = context.relative(path)
        low = rel.lower()
        if path.name.lower() in MCP_FILENAMES or "mcp" in path.name.lower():
            text = context.read_text(path)
            if text:
                try:
                    data = strict_json_loads(text)
                except (json.JSONDecodeError, ValueError):
                    data = None
                if isinstance(data, dict):
                    servers = _find_servers(data)
                    is_named_mcp = path.name.lower() in MCP_FILENAMES or "mcp" in path.name.lower()
                    tools = extract_tool_definitions(data, allow_top_level=is_named_mcp)
                    if servers:
                        config_id = f"mcp-config:{rel}"
                        add_node(config_id, "mcp_config", path.name, rel)
                        for server_name, config in servers:
                            server_id = f"mcp-server:{rel}:{server_name}"
                            transport = "http" if isinstance(config, dict) and config.get("url") else "stdio"
                            add_node(server_id, "mcp_server", str(server_name), rel, {"declared_transport": transport})
                            edges.append({"source": config_id, "target": server_id, "relationship": "declares"})
                    if tools:
                        inventory_id = f"mcp-tool-inventory:{rel}"
                        add_node(inventory_id, "mcp_tool_inventory", path.name, rel)
                        for index, tool in enumerate(tools):
                            tool_name = str(tool.get("name", "unnamed"))
                            tool_id = f"mcp-tool:{rel}:{index}:{tool_name}"
                            add_node(tool_id, "mcp_tool", tool_name, rel, {"definition_index": index})
                            edges.append({"source": inventory_id, "target": tool_id, "relationship": "contains_definition"})
        if path.suffix.lower() == ".json":
            text = context.read_text(path)
            if text:
                try:
                    data = strict_json_loads(text)
                except (json.JSONDecodeError, ValueError):
                    data = None
                declarations = _find_permission_declarations(data)
                if declarations:
                    asset_id = f"agent-asset:{rel}"
                    if asset_id not in seen:
                        add_node(asset_id, "config_asset", path.name, rel)
                    for field_path, field_name, capability_values in declarations:
                        for index, value in enumerate(capability_values):
                            permission_id = f"permission:{rel}:{field_path}:{index}:{value}"
                            add_node(
                                permission_id,
                                "permission_declaration",
                                value,
                                rel,
                                {"field": field_name, "declaration_path": field_path},
                            )
                            edges.append({
                                "source": asset_id,
                                "target": permission_id,
                                "relationship": "declares_capability",
                            })
        if path.name.lower() == "skill.md":
            skill_id = f"skill:{rel}"
            add_node(skill_id, "agent_skill", path.parent.name, rel)
        if any(token in low for token in ("agent", "assistant")) and path.suffix.lower() in {".json", ".toml", ".yaml", ".yml", ".md"}:
            agent_id = f"agent-asset:{rel}"
            add_node(agent_id, "agent_asset", path.name, rel)
    return {
        "nodes": nodes,
        "edges": edges,
        "semantics": (
            "Static inventory relationships inferred from local files. MCP servers and exported tool inventories "
            "are not linked unless the source explicitly links them. Permission nodes represent declarations "
            "found in configuration files, not effective grants. This is not a runtime call graph or proof "
            "of effective permissions."
        ),
    }


def _find_servers(data):
    if not isinstance(data, dict):
        return []
    for key in ("mcpServers", "servers", "mcp_servers"):
        value = data.get(key)
        if isinstance(value, dict):
            return list(value.items())
    return []


def _find_permission_declarations(data):
    """Return explicit permission-like declarations without inferring effective access."""
    found = []

    def walk(value, trail="root"):
        if isinstance(value, dict):
            for key, child in value.items():
                field_path = f"{trail}.{key}"
                if str(key).lower().replace("-", "_") in PERMISSION_KEYS:
                    values = _permission_values(child)
                    if values:
                        found.append((field_path, str(key), values))
                walk(child, field_path)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{trail}[{index}]")

    walk(data)
    return found


def _permission_values(value):
    if isinstance(value, str):
        return [value[:160]] if value.strip() else []
    if isinstance(value, list):
        return [item[:160] for item in value if isinstance(item, str) and item.strip()]
    if isinstance(value, dict):
        values = [str(key)[:160] for key, enabled in value.items() if enabled is True]
        values.extend(item[:160] for item in value.values() if isinstance(item, str) and item.strip())
        return list(dict.fromkeys(values))
    return []
