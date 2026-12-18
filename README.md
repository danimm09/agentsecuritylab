<div align="center">

<img src="assets/agentsecuritylab-mark.svg" alt="AgentSecurityLab mark" width="112" />

# AgentSecurityLab

### AI Agent Security. Tested. Measured. Explained.

**Local-first static security auditing for AI agents, MCP servers, skills, and agent projects.**

[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/danimm09/agentsecuritylab/actions/workflows/ci.yml/badge.svg)](https://github.com/danimm09/agentsecuritylab/actions/workflows/ci.yml)
[![CodeQL](https://github.com/danimm09/agentsecuritylab/actions/workflows/codeql.yml/badge.svg)](https://github.com/danimm09/agentsecuritylab/actions/workflows/codeql.yml)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](CHANGELOG.md)

</div>

AgentSecurityLab discovers agent-related assets and statically reviews supported MCP tool definitions, permissions, skills, memory configuration, secrets, dependency manifests, container/Kubernetes configuration, prompt-bearing files, and selected high-impact execution APIs. It produces explainable findings, a conservative capability inventory, integrity baselines, and portable reports without executing the audited project's code.

> **Status: alpha (`0.2.0`).** This is an experimental static analysis tool, not a penetration-testing product, security certification, or proof that an agent is safe. Rules are heuristic and require independent validation.

## At a glance

- **Static-first:** target project code is not imported, installed, or executed.
- **MCP-focused:** inspect exported tool descriptions and schemas, flag suspicious definitions, and compare definition hashes against a reviewed baseline.
- **Agent inventory:** build an evidence-limited capability graph from discovered configuration and tool inventories.
- **Supply-chain visibility:** inventory supported dependency manifests; optionally query OSV for exact package versions.
- **Reproducibility:** stable finding fingerprints, expiring suppressions, SARIF, SBOM, and a versioned synthetic regression corpus.
- **Local-first:** no account, mandatory service, telemetry, or model API is required.

## Quick start

Requires Python 3.11 or newer. The core package has no mandatory third-party runtime dependencies. Install the optional `yaml` extra (`python -m pip install -e ".[yaml]"`) for structured, safe YAML parsing of Compose and Kubernetes manifests; without it, bounded line-level heuristics are used.

```bash
python -m venv .venv

# Windows PowerShell
.venv\Scripts\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

python -m pip install -e .
agentsl --help
```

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

## MCP tool-definition integrity

Export or save an MCP tool inventory in a supported JSON structure, then create a baseline:

```bash
agentsl mcp baseline create ./project --output .agentsl-mcp-baseline.json
```

After reviewing the baseline and the tool definitions, verify them later:

```bash
agentsl mcp baseline verify ./project --baseline .agentsl-mcp-baseline.json
```

The baseline hashes each exported tool definition, including description, input/output schemas, annotations, and other fields represented in that definition. It reports additions, removals, and changes, including duplicate definitions. It **does not** hash server source code, prove runtime behavior, attest a server identity, or replace a signed software supply-chain process. Store approved baselines in version control and review changes deliberately.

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

The bundled corpus currently contains **22 synthetic, self-authored cases** with benign counterexamples. A perfect result on this small curated dataset only shows that the current rules match those fixtures. It is not a real-world precision/recall estimate, independent validation, or evidence of exploitability. See [the benchmark methodology](docs/benchmark.md).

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

A scan is only as complete as its discovered assets and applicable analyzers. Missing coverage is not a clean bill of health. The capability graph is an inventory of observed assets and declared permissions; it does not infer effective privileges or that a configured server actually exposes a tool unless the scanned data explicitly links them.

## Safety and privacy

- Default scans are local and static; target code is not executed.
- Symlinks are skipped; filesystem traversal has file-count, individual-size, total-byte and depth limits.
- Reports are validated before re-rendering and written atomically. Treat reports as sensitive artifacts because they include file paths and security details.
- Secret findings suppress matched values; review all report content before sharing.
- Third-party plugins are disabled by default. `--plugins` imports installed Python code; enable only plugins you trust.
- `--osv` is the only built-in network lookup and requires explicit opt-in.
- The optional Docker image is defense-in-depth for the static scanner, **not** a hardened sandbox for running agents.
- `agentsl scenarios` lists scenario descriptions; it does not execute target agents.

Optional containerized scan (create `target/` with the project to inspect and `reports/` for outputs first):

```bash
mkdir -p target reports
AGENTSL_UID=$(id -u) AGENTSL_GID=$(id -g) docker compose run --rm agentsl
```

On Windows PowerShell, set `AGENTSL_UID` and `AGENTSL_GID` to values accepted by your Docker Desktop environment before running Compose.

Read [SECURITY.md](SECURITY.md) and the [threat model](docs/threat-model.md) before using the tool on sensitive repositories or in CI.

## Development

```bash
python -m pip install -e ".[dev]"
ruff check agentsl tests
python -m pytest --cov=agentsl --cov-report=term-missing --cov-fail-under=75
agentsl benchmark
python -m build
```

See the [architecture](docs/architecture/overview.md), [analyzer reference](docs/analyzers/overview.md), [scoring methodology](docs/scoring.md), [MCP integrity design](docs/mcp-tool-integrity.md), [report schema](docs/report-schema.md), [benchmark methodology](docs/benchmark.md), [threat model](docs/threat-model.md), [development guide](docs/development.md), and [roadmap](ROADMAP.md). See the [0.2.0 release audit](RELEASE_AUDIT.md) and [public release checklist](RELEASE_CHECKLIST.md) for verification scope and publishing steps.

## License

Apache License 2.0. See [LICENSE](LICENSE).
