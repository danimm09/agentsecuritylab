# MCP tool-definition integrity

The implementation references the MCP 2026-07-28 tools specification. MCP tool names, descriptions, input/output schemas, annotations and metadata all influence what an agent believes a tool does and how it can call it. Tool definitions should be treated as untrusted input and changes should be reviewed as supply-chain changes.

## What AgentSecurityLab implements

The local inventory reader recognizes supported JSON exports containing MCP tool definitions. It hashes the canonical JSON representation of each full tool definition object. The hash includes every represented field, not just the tool name or description. A baseline stores source path, tool name and SHA-256 digest. Verification reports added, removed and changed definitions; repeated same-name definitions are counted so duplicates cannot disappear through set conversion.

```bash
# Create after reviewing the exported inventory
agentsl mcp baseline create ./project --output .agentsl-mcp-baseline.json

# Commit the approved baseline and verify after changes
agentsl mcp baseline verify ./project --baseline .agentsl-mcp-baseline.json
```

A changed definition should trigger a review of:

- tool name and intended purpose;
- description and instruction-like text;
- `inputSchema` root shape, properties, required fields and permissive types (structural checks only);
- `outputSchema`, if supplied;
- annotations and declared side effects;
- server/configuration source and release provenance;
- authorization and human approval controls outside the definition itself.

The current scanner recognizes `.mcp.json` as well as common exported configuration names. It applies structural checks to the required object-root `inputSchema` fields and does not resolve external JSON Schema references. See the [MCP tools specification](https://modelcontextprotocol.io/specification/2026-07-28/server/tools).

## What a hash does not prove

The baseline does not attest that the MCP server binary or source code is unchanged, identify the server cryptographically, validate a live `tools/list` exchange, authenticate a remote server, or prove that runtime authorization matches the static declaration. It only detects changes in the scanned exported definition data. A baseline is meaningful only if its first version and subsequent changes are reviewed and stored through a trusted version-control process.

## Known limitations

- The current implementation is a local JSON inventory scanner, not an MCP client.
- Only export shapes recognized by the current MCP analyzer are parsed.
- JSON key ordering is canonicalized, but array order remains significant.
- Tool descriptions and annotations are heuristic signals; benign text may trigger review.
- Runtime tool shadowing, OAuth confusion, transport/session behavior and server-side code changes require dynamic or supply-chain controls beyond this feature.
