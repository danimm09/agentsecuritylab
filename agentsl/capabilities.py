"""Build a conservative, source-linked inventory (never infer runtime reachability)."""

from __future__ import annotations

import hashlib
import json
import tomllib
from pathlib import Path
from typing import Any

from agentsl.analyzers.mcp import extract_tool_definitions
from agentsl.analyzers.permissions import PERMISSION_KEYS, _flatten_values
from agentsl.context import ProjectContext
from agentsl.json_utils import strict_json_loads

MCP_FILENAMES = {
    "mcp.json", "mcp_config.json", "claude_desktop_config.json",
    "cline_mcp_settings.json", "mcp-tools.json", "tools.json",
}
STRUCTURED_SUFFIXES = {".json", ".toml", ".yaml", ".yml"}
SKILL_SUPPORT_DIRS = {"scripts", "references", "assets"}


def build_capability_graph(context: ProjectContext) -> dict:
    nodes: list[dict] = []
    edges: list[dict] = []
    seen_nodes: set[str] = set()
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(
        node_id: str,
        kind: str,
        label: str,
        source: str | None = None,
        attributes: dict | None = None,
    ):
        if node_id not in seen_nodes:
            seen_nodes.add(node_id)
            nodes.append({
                "id": node_id,
                "type": kind,
                "label": label[:160],
                "source": source,
                "attributes": attributes or {},
            })

    def add_edge(source: str, target: str, relationship: str):
        key = (source, target, relationship)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": source, "target": target, "relationship": relationship})

    skill_roots = {
        path.parent for path in context.files if path.name.lower() == "skill.md"
    }

    for path in context.files:
        rel = context.relative(path)
        low = rel.lower()
        name = path.name.lower()

        if name in MCP_FILENAMES or "mcp" in name:
            data = _read_json(context, path)
            if isinstance(data, dict):
                servers = _find_servers(data)
                is_named_mcp = name in MCP_FILENAMES or "mcp" in name
                tools = extract_tool_definitions(data, allow_top_level=is_named_mcp)

                config_id = None
                if servers:
                    config_id = f"mcp-config:{rel}"
                    add_node(config_id, "mcp_config", path.name, rel)

                server_ids = {}
                for server_name, config in servers:
                    server_hash = _stable_hash(str(server_name))[:16]
                    server_id = f"mcp-server:{rel}:{server_hash}"
                    server_ids[str(server_name)] = server_id
                    transport = (
                        "http" if isinstance(config, dict) and config.get("url")
                        else "stdio"
                    )
                    add_node(
                        server_id, "mcp_server", str(server_name), rel,
                        {"declared_transport": transport},
                    )
                    if config_id:
                        add_edge(config_id, server_id, "declares")

                if tools:
                    inventory_id = f"mcp-tool-inventory:{rel}"
                    add_node(inventory_id, "mcp_tool_inventory", path.name, rel)
                    for tool in tools:
                        tool_name = str(tool.get("name", "unnamed"))
                        tool_id, digest = _tool_node_id(rel, tool)
                        add_node(
                            tool_id, "mcp_tool", tool_name, rel,
                            {"definition_sha256": digest},
                        )
                        add_edge(inventory_id, tool_id, "contains_definition")

                # A server-to-tool edge is emitted only when definitions are
                # literally nested in that server's own local configuration.
                for server_name, config in servers:
                    if not isinstance(config, dict) or not isinstance(config.get("tools"), list):
                        continue
                    server_id = server_ids.get(str(server_name))
                    if not server_id:
                        continue
                    nested_tools = [
                        item for item in config["tools"]
                        if isinstance(item, dict) and isinstance(item.get("name"), str)
                    ]
                    for tool in nested_tools:
                        tool_id, digest = _tool_node_id(rel, tool)
                        add_node(
                            tool_id, "mcp_tool", str(tool["name"]), rel,
                            {"definition_sha256": digest},
                        )
                        add_edge(server_id, tool_id, "contains_exported_definition")

        if path.suffix.lower() in STRUCTURED_SUFFIXES:
            data = _read_structured(context, path)
            declarations = _find_permission_declarations(data)
            if declarations:
                is_agent_asset = any(
                    token in low for token in ("agent", "assistant", "mcp")
                )
                asset_kind = "agent_asset" if is_agent_asset else "config_asset"
                asset_id = f"{asset_kind}:{rel}"
                add_node(asset_id, asset_kind, path.name, rel)
                for field_path, field_name, capability_values in declarations:
                    for value in capability_values:
                        permission_hash = _stable_hash(f"{field_path}|{value}")[:20]
                        permission_id = f"permission:{rel}:{permission_hash}"
                        add_node(
                            permission_id,
                            "permission_declaration",
                            value,
                            rel,
                            {
                                "field": field_name,
                                "declaration_path": field_path,
                            },
                        )
                        add_edge(asset_id, permission_id, "declares_capability")

        if name == "skill.md":
            skill_id = f"skill:{rel}"
            add_node(skill_id, "agent_skill", path.parent.name, rel)
            for asset in _skill_support_assets(context, path.parent):
                if asset == path:
                    continue
                asset_rel = context.relative(asset)
                skill_asset_id = f"skill-asset:{asset_rel}"
                add_node(
                    skill_asset_id,
                    "skill_asset",
                    asset.name,
                    asset_rel,
                    {"suffix": asset.suffix.lower()},
                )
                add_edge(skill_id, skill_asset_id, "contains_asset")

        if any(token in low for token in ("agent", "assistant")) and path.suffix.lower() in {
            ".json", ".toml", ".yaml", ".yml", ".md"
        }:
            agent_id = f"agent-asset:{rel}"
            add_node(agent_id, "agent_asset", path.name, rel)

    return {
        "nodes": nodes,
        "edges": edges,
        "semantics": (
            "Static, source-linked inventory. YAML/TOML/JSON permission declarations are represented as declarations, "
            "not effective grants. MCP server-to-tool edges are emitted only for tool definitions nested directly in "
            "that server's local configuration; exported inventories remain separate unless the source links them. "
            "Skill assets are linked only by directory containment. No runtime reachability, call graph, data flow, "
            "authorization result, or effective permission set is inferred."
        ),
    }


def _read_json(context: ProjectContext, path: Path):
    text = context.read_text(path)
    if text is None:
        return None
    try:
        return strict_json_loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None


def _read_structured(context: ProjectContext, path: Path):
    text = context.read_text(path)
    if text is None:
        return None
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            return strict_json_loads(text)
        if suffix == ".toml":
            return tomllib.loads(text)
        if suffix in {".yaml", ".yml"}:
            from agentsl.analyzers.configuration import _parse_yaml_documents

            return _parse_yaml_documents(text)
    except (json.JSONDecodeError, ValueError, tomllib.TOMLDecodeError, RecursionError):
        return None
    return None


def _find_servers(data: Any):
    if not isinstance(data, dict):
        return []
    for key in ("mcpServers", "servers", "mcp_servers"):
        value = data.get(key)
        if isinstance(value, dict):
            return list(value.items())
    return []


def _find_permission_declarations(data: Any):
    """Return explicit permission-like declarations without inferring effective access."""
    found = []

    def walk(value, trail="root"):
        if isinstance(value, dict):
            for key, child in value.items():
                field_path = f"{trail}.{key}"
                if str(key).lower().replace("-", "_") in PERMISSION_KEYS:
                    values = _flatten_values(child)
                    if values:
                        found.append((field_path, str(key), list(dict.fromkeys(values))))
                walk(child, field_path)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{trail}[{index}]")

    walk(data)
    return found


def _tool_node_id(source: str, tool: dict) -> tuple[str, str]:
    canonical = json.dumps(tool, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"mcp-tool:{source}:{digest[:24]}", digest


def _stable_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _skill_support_assets(context: ProjectContext, root: Path):
    for asset in context.files:
        if (asset.parent == root and asset.name.lower() == "skill.md") or root not in asset.parents:
            continue
        if root == context.root:
            relative_parts = asset.relative_to(root).parts
            if not relative_parts or relative_parts[0].lower() not in SKILL_SUPPORT_DIRS:
                continue
        yield asset
