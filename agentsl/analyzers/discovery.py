"""Identify common agent, prompt, skills, and MCP project assets."""

from __future__ import annotations

from agentsl.context import ProjectContext

ASSET_MARKERS = {
    "agents": ("agent", "agents", "assistant", "assistants"),
    "mcp": ("mcp", "server", "servers"),
    "skills": ("skill", "skills", "plugin", "plugins", "extension", "extensions"),
    "prompts": ("prompt", "prompts", "system", "instructions"),
}


def discover_assets(context: ProjectContext) -> dict[str, list[str]]:
    results = {key: [] for key in ASSET_MARKERS}
    for path in context.files:
        rel = context.relative(path)
        lower_path = rel.lower()
        for category, markers in ASSET_MARKERS.items():
            if any(marker in lower_path for marker in markers):
                results[category].append(rel)
        if path.name.lower() in {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json", "mcp-tools.json", "tools.json"}:
            if rel not in results["mcp"]:
                results["mcp"].append(rel)
    return {key: sorted(set(value)) for key, value in results.items()}
