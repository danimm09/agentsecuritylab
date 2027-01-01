<div align="center">

<img src="assets/agentsecuritylab-mark.svg" alt="AgentSecurityLab mark" width="112" />

# AgentSecurityLab

### AI Agent Security. Tested. Measured. Explained.

**Local-first static security auditing for AI agents, MCP servers, skills, and agent projects.**

[![Stars](https://img.shields.io/github/stars/danimm09/agentsecuritylab?style=social)](https://github.com/danimm09/agentsecuritylab/stargazers)
[![Forks](https://img.shields.io/github/forks/danimm09/agentsecuritylab?style=social)](https://github.com/danimm09/agentsecuritylab/network/members)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/danimm09/agentsecuritylab/actions/workflows/ci.yml/badge.svg)](https://github.com/danimm09/agentsecuritylab/actions/workflows/ci.yml)
[![CodeQL](https://github.com/danimm09/agentsecuritylab/actions/workflows/codeql.yml/badge.svg)](https://github.com/danimm09/agentsecuritylab/actions/workflows/codeql.yml)
[![Coverage gate](https://img.shields.io/badge/coverage%20gate-%E2%89%A575%25-brightgreen.svg)](https://github.com/danimm09/agentsecuritylab/actions/workflows/ci.yml)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](CHANGELOG.md)

</div>

AgentSecurityLab discovers agent-related assets and statically reviews supported MCP tool definitions, permissions, skills, memory configuration, secrets, dependency manifests, container/Kubernetes configuration, prompt-bearing files, and selected high-impact execution APIs. It produces explainable findings, a conservative capability inventory, integrity baselines, and portable reports without executing the audited project's code.

> **Status: alpha candidate (`0.3.0a1`, not yet released).** This is an experimental static analysis tool, not a penetration-testing product, security certification, or proof that an agent is safe. Rules are heuristic and require independent validation.

## At a glance

- **Static-first:** target project code is not imported, installed, or executed.
- **MCP-focused:** inspect exported tool descriptions and schemas, flag suspicious definitions, and compare definition hashes against a reviewed baseline.
- **Agent inventory:** build an evidence-limited capability graph from discovered configuration and tool inventories.
- **Supply-chain visibility:** inventory supported dependency manifests; optionally query OSV for exact package versions.
- **Reproducibility:** stable finding fingerprints, expiring suppressions, SARIF, SBOM, and a versioned synthetic regression corpus.
- **Local-first:** no account, mandatory service, telemetry, or model API is required.

## Quick start

Requires Python 3.11 or newer. Clone the repository and install the optional `yaml` extra for structured, safe parsing of Compose and Kubernetes manifests. The core package itself has no mandatory third-party runtime dependencies; without the extra, bounded line-level heuristics are used for those YAML surfaces.

```bash
git clone https://github.com/danimm09/agentsecuritylab.git
cd agentsecuritylab

python -m venv .venv

# Windows PowerShell
.venv\Scripts\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

python -m pip install -e ".[yaml]"
agentsl --help
```

For the core-only installation, use `python -m pip install -e .` instead. For development, install `python -m pip install -e ".[dev,yaml]"`.

Run a local scan:

```bash
agentsl scan ./path-to-your-agent --output-dir ./security-report
```

The default output includes:

- `agentsl-report.html` — standalone filterable report.
- `agentsl-report.json` — validated structured result (schema 1.2).
- `agentsl-report.md` — review-friendly report.
- `agentsl-report.sarif` — SARIF 2.1.0 for compatible code-scanning workflows.
- `agentsl-capability-graph.json` — static agent, MCP, skill and declared-permission inventory with evidence-backed relations.

More output formats:

```bash
agentsl scan ./project --format html,json,md,sarif,graph,cyclonedx,spdx
```

The SBOM exports are inventories of components found in supported manifests. They are not a complete build-resolved SBOM unless all relevant lockfiles are present and supported.

## Example execution

Scan the bundled vulnerable-agent demo project:

```bash
$ agentsl scan examples/vulnerable-agent --output-dir ./security-report --format html,json,md,sarif
AgentSecurityLab 0.3.0a1: 17 finding(s), 0 suppressed, score 71.9/100, 87.0% (broad coverage)
  security-report/agentsl-report.html
  security-report/agentsl-report.json
  security-report/agentsl-report.md
  security-report/agentsl-report.sarif
  security-report/agentsl-capability-graph.json
```

Sample JSON output excerpt:

```json
{
  "score": {
    "value": 71.9,
    "label": "needs-attention",
    "coverage_percent": 87.0,
    "coverage_status": "broad",
    "assessed_categories": ["agent_permissions", "configuration_security", "dependencies", "mcp_security", "prompt_injection", "secrets_exposure", "tool_execution"],
    "unassessed_categories": ["agent_memory", "skills_supply_chain"],
    "category_details": {
      "mcp_security": {
        "name": "MCP Tool Security",
        "status": "assessed",
        "score": 48.0,
        "finding_count": 4,
        "remediation_hint": "Review MCP tool definitions for duplicate names, missing schemas, shell launches, and embedded credentials."
      },
      "secrets_exposure": {
        "name": "Secret Exposure",
        "status": "assessed",
        "score": 100.0,
        "finding_count": 0
      }
    }
  },
  "findings": [
    {
      "rule_id": "ASL-MCP-002",
      "title": "MCP server launches a shell command",
      "severity": "high",
      "category": "mcp_security",
      "evidence": "server=demo-tools; shell interpreter pattern detected",
      "remediation": "Prefer a fixed executable and explicit argument list."
    }
  ]
}
```

The `agentsl compare` command also refuses incomplete reports: a partial scan cannot prove that a finding was resolved. The HTML report (`agentsl-report.html`) is self-contained and includes a category assessment grid that distinguishes between **assessed** categories (relevant assets found and analyzed) and **not assessed** categories (no applicable assets discovered). Not assessed does not mean safe — it means the scanner could not evaluate that surface.

A scan that reaches file, size, depth or directory limits, cannot inspect filesystem entries, or has analyzer failures is marked **incomplete**. Its final score is withheld (`value: null`) and any calculated score is retained only as `provisional_value`. The CLI exits with status `2` by default, after writing the reports. Use `--allow-incomplete` only when a partial scan is an intentional choice; the report continues to display the warning. AgentSecurityLab also refuses to create suppression baselines from incomplete scans.

## MCP tool-definition integrity

Export or save an MCP tool inventory in a supported JSON structure, then create a baseline:

```bash
agentsl mcp baseline create ./project --output .agentsl-mcp-baseline.json
```

After reviewing the baseline and the tool definitions, verify them later:

```bash
agentsl mcp baseline verify ./project --baseline .agentsl-mcp-baseline.json
```

The baseline hashes each exported tool definition, including description, input/output schemas, annotations, and other fields represented in that definition. It reports additions, removals, and changes, including duplicate definitions. Creation and verification refuse incomplete discovery or malformed MCP-named JSON so a partial inventory cannot be mistaken for an approved baseline. It **does not** hash server source code, prove runtime behavior, attest a server identity, or replace a signed software supply-chain process. Store approved baselines in version control and review changes deliberately.

## Finding baselines and suppressions

Generate a reasoned baseline from an existing scan:

```bash
agentsl baseline create ./project --reason "Accepted legacy findings; tracked in issue SEC-42" --expires 2027-06-30
```

Then use it in later scans:

```bash
agentsl scan ./project --baseline .agentsl-baseline.json
```

Suppressions must have a reason and future expiry. Review them periodically; do not use a baseline to hide newly introduced findings.

A project may also define `[scan]` settings and `[[suppressions]]` in `.agentsl.toml`. See [`.agentsl.toml.example`](.agentsl.toml.example).

## Validation and release readiness

The project maintains a synthetic rule-regression corpus, not an independent accuracy benchmark. It currently has 49 cases and positive fixtures for 63 of 64 built-in rules; OSV-backed vulnerability reporting is exercised separately with a mocked advisory response. See [benchmark methodology](docs/benchmark.md) for what those figures do and do not mean.

See [release readiness](docs/release-readiness.md) for the evidence required before a stable release and for the independent evaluation still needed before making precision/recall claims.

## Policy-as-code CI gates

Scan reports can be checked against a version-controlled TOML policy. This is separate from finding suppressions and does not change the report:

```bash
agentsl scan ./project --format json,sarif --output-dir ./security-report --allow-incomplete
agentsl gate ./security-report/agentsl-report.json --policy ./examples/policy/strict.toml
```

The gate can enforce severity thresholds, minimum analyzer-category coverage, complete assessments, denied rule IDs and a maximum visible finding count. It returns a machine-readable JSON result and a CI exit code. See [policy-as-code documentation](docs/policy-as-code.md).

## Optional OSV advisory lookup

The dependency analyzer inventories supported manifest/lockfile entries locally. To query OSV for exact versions, explicitly opt in:

```bash
agentsl scan ./project --osv
```

This sends package names, ecosystems, and exact versions to `api.osv.dev`; it does not upload project files. Network requests can disclose dependency information, so the option is off by default. OSV results are point-in-time advisory data and still require affected-version review.

## Benchmark and rule catalogue

Run the bundled local regression corpus:

```bash
agentsl benchmark
```

List rule IDs and metadata:

```bash
agentsl rules
```

The bundled corpus currently contains **38 synthetic, self-authored cases** with benign counterexamples. The benchmark command returns a non-zero exit status if a fixture has an unexpected finding, a missing expected finding, an analyzer error, or incomplete discovery. A perfect result on this small curated dataset only shows that the current rules match those fixtures. It is not a real-world precision/recall estimate, independent validation, or evidence of exploitability. See [the benchmark methodology](docs/benchmark.md).

## Detection rule catalogue

| Rule | Area | Severity | What it detects |
|------|------|----------|-----------------|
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

Full rule metadata (IDs, references, severity rationale) is available via `agentsl rules` and in the [analyzer reference](docs/analyzers/overview.md).

## Format × framework compatibility matrix

| Format | MCP servers | Python deps | Node deps | Docker | Kubernetes | CI integration |
|--------|-------------|-------------|-----------|--------|------------|----------------|
| JSON | Yes | requirements.txt (including bounded local `-r`/`-c` includes), pyproject.toml, Pipfile, Pipfile.lock, Poetry/uv lockfiles | package.json, package-lock.json, pnpm, Yarn and Bun text lockfiles | Dockerfile, Compose | YAML manifests | Generic ingestion |
| HTML | Yes | Yes | Yes | Yes | Yes | Local review |
| Markdown | Yes | Yes | Yes | Yes | Yes | PR comments |
| SARIF 2.1.0 | Yes | Yes | Yes | Yes | Yes | GitHub Code Scanning |
| CycloneDX 1.5 | No | Yes | Yes | No | No | SBOM toolchains |
| SPDX 2.3 | No | Yes | Yes | No | No | SBOM toolchains |
| Capability graph | Yes | No | No | No | No | Asset inventory |

## What it checks — and what it does not

| Area | Current static review | Not established by this release |
|---|---|---|
| Agent discovery | Common agent, skills, MCP and configuration assets | Discovery of every framework-specific asset |
| MCP tool security | Exported JSON tool descriptions, input schemas, selected annotations, suspicious instruction patterns, missing schemas and duplicate names | Live MCP protocol probing, server identity, runtime authorization or exploitability |
| MCP integrity | Hash and compare complete exported tool definitions | Integrity of server binaries, source code, runtime or deployment |
| Permissions | Supported JSON permission declarations and selected broad capabilities | Effective permissions across every framework/runtime |
| Agent Skills | `SKILL.md` metadata and selected supporting script patterns | Skill provenance, execution behavior or complete policy enforcement |
| Memory | Selected configuration indicators for persistence and controls | Runtime memory isolation or proof of poisoning |
| Secrets | Common private-key/token/password patterns with value redaction | Absence of custom, encoded or split secrets |
| Configuration | Selected Docker, Compose and Kubernetes patterns | Runtime cluster/container posture |
| Dependencies | Selected Python and Node manifests/lockfiles; optional OSV lookup | Complete dependency resolution or malware verdict |
| Prompt review | A small set of instruction-override and exfiltration indicators | Whether a prompt-injection attack succeeds end-to-end |
| Tool execution | Selected Python AST and JS/TS API patterns | Full taint analysis, data flow or exploitability |

A scan is only as complete as its discovered assets and applicable analyzers. Missing coverage is not a clean bill of health. The numerical score is conditional on assessed categories and is always paired with a weighted coverage band (`broad`, `partial`, or `limited`). The capability graph is an inventory of observed assets and declared permissions; it does not infer effective privileges or that a configured server actually exposes a tool unless the scanned data explicitly links them.

## Safety and privacy

- Default scans are local and static; target code is not executed.
- Symlinks are skipped; filesystem traversal has file-count, individual-size, total-byte and depth limits.
- Reports are validated before re-rendering and written atomically. Treat reports as sensitive artifacts because they include file paths and security details.
- Secret findings suppress matched values; review all report content before sharing.
- Third-party plugins are disabled by default. `--plugins` imports installed Python code; enable only plugins you trust.
- `--osv` is the only built-in network lookup and requires explicit opt-in.
- The optional Docker image is defense-in-depth for the static scanner, **not** a hardened sandbox for running agents.
- The repository self-scan workflow excludes the intentionally vulnerable demo, synthetic benchmark corpus, and tests containing fake credentials; these are regression inputs, not production source.
- `agentsl scenarios` lists scenario descriptions; it does not execute target agents.

Optional containerized scan (create `target/` with the project to inspect and `reports/` for outputs first):

```bash
mkdir -p target reports
AGENTSL_UID=$(id -u) AGENTSL_GID=$(id -g) docker compose run --rm agentsl
```

On Windows PowerShell, set `AGENTSL_UID` and `AGENTSL_GID` to values accepted by your Docker Desktop environment before running Compose.

Read [SECURITY.md](SECURITY.md) and the [threat model](docs/threat-model.md) before using the tool on sensitive repositories or in CI.

## Development

The repository pins its development and release toolchain in `uv.lock`. To reproduce CI:

```bash
uv sync --locked --extra dev
uv run ruff check agentsl tests
uv run python -m pytest --cov=agentsl --cov-report=term-missing --cov-fail-under=75
uv run python -m agentsl benchmark
uv build --sdist --wheel
```

For a pip-only environment, the development extra remains available with `python -m pip install -e ".[dev,yaml]"`.
