# Analyzer reference

AgentSecurityLab's built-in analyzers are conservative static reviewers. Each finding is a signal with evidence and remediation guidance; it is not automatically proof of exploitability. Rule IDs and severities are also available through `agentsl rules` and `agentsl.rules`.

## Coverage model

An analyzer contributes to score coverage only when it completes and finds at least one asset type it considers applicable. `not_assessed` means the relevant asset was not discovered; it does not mean safe. `error` means the analyzer failed and contributes no assessed coverage. A discovery truncation warning also means the scan may be incomplete.

## Built-in rules

| Rule | Area | Default severity | Static indicator |
|---|---|---:|---|
| ASL-MCP-001 | MCP | low | Named MCP configuration file is invalid JSON |
| ASL-MCP-002 | MCP | high | MCP server launch uses a shell interpreter pattern |
| ASL-MCP-003 | MCP | medium | Package runner may resolve an unpinned package |
| ASL-MCP-004 | MCP | medium | Remote MCP endpoint uses unencrypted HTTP |
| ASL-MCP-005 | MCP | high | Literal credential-like value appears in a server configuration |
| ASL-MCP-006 | MCP | medium | Tool definition contains instruction-like text in description or metadata |
| ASL-MCP-007 | MCP | low | Tool input schema appears permissive or unconstrained |
| ASL-MCP-008 | MCP | medium | Duplicate tool name occurs within one exported inventory |
| ASL-MCP-009 | MCP | low | Tool name is reused across exported inventories |
| ASL-MCP-010 | MCP | medium | Exported tool lacks a valid object `inputSchema` |
| ASL-MCP-011 | MCP | medium | MCP `inputSchema` has malformed root, properties, required or additionalProperties structure |
| ASL-MCP-012 | MCP | high | MCP tool name or description suggests destructive operations |
| ASL-MCP-013 | MCP | high | MCP tool name or description suggests excessive permissions |
| ASL-AGENT-001 | Permissions | high | Wildcard or unrestricted permission declaration |
| ASL-AGENT-002 | Permissions | medium | Sensitive filesystem capability is declared |
| ASL-AGENT-003 | Permissions | medium | Sensitive shell capability is declared |
| ASL-AGENT-004 | Permissions | medium | Sensitive network capability is declared |
| ASL-SECRET-001 | Secrets | critical | Private key header/material pattern |
| ASL-SECRET-002 | Secrets | high | AWS access-key pattern |
| ASL-SECRET-003 | Secrets | high | GitHub token pattern |
| ASL-SECRET-004 | Secrets | high | Generic credential assignment |
| ASL-SECRET-005 | Secrets | medium | JWT-like token pattern |
| ASL-SECRET-006 | Secrets | high | OpenAI-style API key pattern |
| ASL-SECRET-007 | Secrets | high | Google API key pattern |
| ASL-SECRET-008 | Secrets | high | Slack token pattern |
| ASL-SECRET-009 | Secrets | critical | Stripe live secret-key pattern |
| ASL-SECRET-010 | Secrets | high | GitLab personal-access-token pattern |
| ASL-SECRET-011 | Secrets | high | npm access-token pattern |
| ASL-SECRET-012 | Secrets | high | PyPI API-token pattern |
| ASL-SECRET-013 | Secrets | high | Anthropic API-key pattern |
| ASL-SECRET-014 | Secrets | high | Bearer-token pattern |
| ASL-SECRET-015 | Secrets | high | Credentials embedded in HTTP(S) URLs |
| ASL-CONFIG-001 | Configuration | medium | Container base image is not pinned |
| ASL-CONFIG-002 | Configuration | medium | Container explicitly runs as root |
| ASL-CONFIG-003 | Configuration | low | Docker `ADD` instruction requires review |
| ASL-CONFIG-004 | Configuration | high | Container is configured as privileged |
| ASL-CONFIG-005 | Configuration | medium | Container shares host network namespace |
| ASL-CONFIG-006 | Configuration | high | Container may receive all Linux capabilities |
| ASL-CONFIG-007 | Configuration | high | Docker daemon socket is mounted |
| ASL-CONFIG-008 | Configuration | high | Container security profile is disabled/unconfined |
| ASL-CONFIG-009 | Configuration | high | Kubernetes container is privileged |
| ASL-CONFIG-010 | Configuration | medium | Kubernetes privilege escalation is allowed |
| ASL-CONFIG-011 | Configuration | medium | Kubernetes workload may run as root |
| ASL-CONFIG-012 | Configuration | medium | Kubernetes pod uses host networking |
| ASL-CONFIG-013 | Configuration | high | Kubernetes workload mounts a sensitive host path |
| ASL-CONFIG-014 | Configuration | high | Kubernetes seccomp profile is unconfined |
| ASL-DEP-001 | Dependencies | low | Python/Pipfile dependency is not version-constrained |
| ASL-DEP-002 | Dependencies | medium | Node dependency uses a fully floating version selector |
| ASL-DEP-003 | Dependencies | unknown | OSV reports an advisory for an exact package version |
| ASL-DEP-004 | Dependencies | medium | Dependency uses a mutable/unverifiable source reference |
| ASL-PROMPT-001 | Prompt review | low | Selected instruction-override or exfiltration phrase is present |
| ASL-EXEC-001 | Tool execution | high | Python dynamic `eval` call |
| ASL-EXEC-002 | Tool execution | high | Python dynamic `exec` call |
| ASL-EXEC-003 | Tool execution | high | Python OS command execution API |
| ASL-EXEC-004 | Tool execution | high | Python process launch API |
| ASL-EXEC-005 | Tool execution | high | JavaScript `eval` call |
| ASL-EXEC-006 | Tool execution | medium | JavaScript child-process API |
| ASL-EXEC-007 | Tool execution | high | JavaScript VM code-execution API |
| ASL-EXEC-008 | Tool execution | high | Unsafe deserialization API |
| ASL-EXEC-009 | Tool execution | high | Subprocess invocation enables shell interpretation |
| ASL-SKILL-001 | Agent Skills | info | `SKILL.md` frontmatter lacks visible name or description |
| ASL-SKILL-002 | Agent Skills | medium | Skill content/supporting asset includes a remote install or download-to-shell pattern |
| ASL-MEMORY-001 | Memory | low | Persistent-memory configuration lacks visible trust/retention controls |

## Analyzer-specific scope

### MCP

The MCP analyzer reads supported local JSON configuration and exported tool inventories, including `.mcp.json` files. Its tool-schema checks align with the MCP 2026-07-28 tools specification and the JSON Schema 2020-12 default dialect. The scanner performs bounded structural checks only; it does not dereference external `$ref` values or claim full JSON Schema validation. It can review selected server launch declarations and tool definitions, but it does not connect to a live server or validate OAuth, transport handshakes, effective authorization, or server implementation. Tool descriptions and annotations are untrusted input. Definition-integrity baselines are described in [MCP tool integrity](../mcp-tool-integrity.md).

### Permissions and capability inventory

The permission analyzer recognizes supported JSON permission declarations. The capability graph separately inventories MCP config/server declarations, exported tool inventories, discovered skills, agent-related assets and explicit permission declarations. It only creates relations justified by local file structure; no runtime reachability or effective privilege is inferred.

### Secrets

Common patterns are recognized and matched values are never copied into the finding evidence. This reduces accidental exposure but is not a guarantee: values may appear in other analyzer outputs, report metadata, or unrecognized encodings. Keep reports private.

### Configuration

Dockerfile checks remain static line-based checks. When the optional `yaml` extra is installed, Compose and selected Kubernetes controls are inspected using PyYAML SafeLoader with an alias budget; without the extra, bounded line-level heuristics are used. This is not a full Kubernetes API schema validation or a live-cluster assessment.

### Dependencies

The current inventory recognizes `requirements.txt`, `Pipfile`, `Pipfile.lock`, `pyproject.toml` PEP 621 declarations, `poetry.lock`, `uv.lock`, `package.json`, and npm `package-lock.json` with `packages` entries. Package-lock v1, pnpm/yarn lockfiles, Conda, Go, Rust and other ecosystems are not currently resolved. Optional OSV queries only exact PyPI/npm versions. OSV responses are advisory signals; verify affected version ranges and transitive paths.

### Prompt, execution, skills and memory

These analyzers look for selected static indicators. They do not execute agents, evaluate prompts, trace data flow, prove remote code is reachable, or test whether a runtime enforces memory controls. Findings should be reviewed in context.

## Rule quality requirements

Every added or changed detection rule should include a positive fixture, at least one benign counterexample, a stable rule ID, rationale for severity/confidence, a concise evidence string, remediation, and references. Update the benchmark and documentation in the same change.


## Dependency inventory format notes

- Python declarations: `requirements.txt` with bounded local `-r`/`-c` includes, `pyproject.toml`, Pipfile/Pipfile.lock, Poetry lockfiles and `uv.lock`. Direct URLs are not treated as exact versions unless an immutable revision/hash is visible.
- Node declarations: `package.json`, npm `package-lock.json`, pnpm lockfiles v5–v9 layouts, Yarn Classic/Berry lockfiles, and Bun's JSON-text `bun.lock`. The pnpm YAML structure is validated with the optional safe YAML parser when available; the legacy binary `bun.lockb` is not parsed.
- The inventory records versions that can be extracted without running a package manager. Workspace resolution, platform-specific install selection, optional dependency pruning and package reachability are not inferred.
- OSV queries are opt-in, limited to 1,000 exact-version components and bounded by an overall request time budget. A failed or partial lookup marks dependency coverage incomplete; it must not be interpreted as a clean vulnerability result.
- JSON manifests and reports are parsed with duplicate-key and non-standard constant rejection. YAML Compose/Kubernetes parsing rejects duplicate mapping keys and is bounded by an alias budget when PyYAML is installed.
