# Capability graph

AgentSecurityLab's capability graph is a **static, source-linked inventory** assembled from files discovered during a scan. It is intended to help a reviewer understand which agent-related assets and declarations are present and where they came from.

It is not a runtime call graph, proof of effective permissions, reachability analysis, or exploitability assessment.

## Node types

| Node type | Meaning |
|---|---|
| \`agent_asset\` | A local file whose path indicates agent/assistant configuration or instructions. |
| \`config_asset\` | A structured configuration file that declares permissions but is not identified as an agent asset by its path. |
| \`permission_declaration\` | A value found under a recognized permission-like key such as \`permissions\`, \`allowed_tools\`, \`capabilities\`, or \`scopes\`. |
| \`mcp_config\` | A local MCP server configuration file. |
| \`mcp_server\` | A server entry explicitly declared in an MCP configuration. Its transport field is a declaration, not a verified live transport. |
| \`mcp_tool_inventory\` | A local exported MCP tool-definition inventory. |
| \`mcp_tool\` | A tool definition present in an exported inventory or directly nested under a server entry. |
| \`agent_skill\` | A discovered \`SKILL.md\` manifest. |
| \`skill_asset\` | A supporting file contained by a discovered Skill directory. |

Permission declarations are read from JSON, YAML and TOML when those files can be parsed safely. YAML parsing uses the project's bounded safe loader when PyYAML is installed.

## Relationships

| Relationship | Evidence required |
|---|---|
| \`declares\` | An MCP configuration contains a named server entry. |
| \`contains_definition\` | An exported local inventory contains a tool definition. |
| \`contains_exported_definition\` | A tool definition is nested directly inside a server's local configuration. |
| \`declares_capability\` | A structured file contains a recognized permission-like declaration. |
| \`contains_asset\` | A supporting file is within the discovered Skill directory and allowed asset scope. |

An MCP server configuration and a separate tool inventory are **not linked** merely because they occur in the same project. The graph creates a server-to-tool edge only when the tool definition is explicitly nested in that server's configuration.

Tool node IDs are derived from the source path and canonical definition hash. Reordering an exported array therefore does not change the identity of unchanged definitions.

## Interpretation and limitations

- A permission node records a declaration. It does not show whether a framework accepts, grants, enforces, inherits or overrides that permission.
- A server node records local configuration. AgentSecurityLab does not connect to that server or verify that it is running.
- A tool node records an exported definition. It does not prove that the server exposes the tool at runtime or that an agent can invoke it.
- A Skill-to-asset edge records directory containment. It does not prove that the Skill reads or executes that asset.
- No data-flow, taint, call-graph, authorization, tenant-isolation or attack-path relationship is inferred.
- Missing graph nodes mean that no supported local declaration was recognized, not that the capability is absent.

Use the graph as a navigation and review aid alongside analyzer findings, diagnostics and scan coverage. Do not treat it as a security verdict.
