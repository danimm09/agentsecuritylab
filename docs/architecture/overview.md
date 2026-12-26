# Architecture overview

AgentSecurityLab is a local-first Python application with a command-line interface, bounded project discovery, independently executed analyzers, a normalized report model, a coverage-aware triage score, and portable renderers.

```text
CLI
 ├── scan / report / compare / baseline / mcp / benchmark / rules
 └── ScanConfig + project root
       ↓
Bounded Project Discovery
 ├── depth, file-count, file-size and total-byte limits
 ├── symlink rejection, exclusions and text readers
 └── .agentsl.toml validation and explicit CLI overrides
       ↓
Analyzer Engine
 ├── MCP / permissions / secrets / configuration / dependencies
 ├── prompt indicators / tool execution / skills / memory
 └── optional trusted third-party entry-point plugins
       ↓
Normalization & Review
 ├── finding validation and fingerprint deduplication
 ├── reasoned, expiring suppressions
 ├── same-file co-location review signals
 ├── conservative capability inventory
 └── category applicability and coverage-aware score
       ↓
Output
 ├── JSON / HTML / Markdown / SARIF
 ├── capability graph JSON
 ├── CycloneDX / SPDX component inventory
 └── deterministic comparison and MCP definition baselines
```

## Module boundaries

- `agentsl.context`: validates configuration, discovers eligible files and provides bounded text reads. It never imports target files.
- `agentsl.analyzers`: independent analyzers return `AnalyzerOutput`; failures are isolated and marked as `error`.
- `agentsl.engine`: runs analyzers, deduplicates results, applies suppressions, computes summaries and assembles `ScanResult`.
- `agentsl.models`: versioned report structures and strict validation for imported report JSON.
- `agentsl.risk`: conservative same-file co-location review signals; it does not claim a proven exploit chain.
- `agentsl.capabilities`: a source-linked declaration inventory. No live reachability is inferred.
- `agentsl.scoring`: transparent weighted heuristic with `not_assessed` categories excluded.
- `agentsl.reporting`: atomic JSON/HTML/Markdown/SARIF/graph/SBOM output and strict re-rendering.
- `agentsl.mcp_baseline`: integrity snapshots of exported MCP tool definition objects.
- `agentsl.benchmark`: runs the versioned, local synthetic regression fixtures.

## Extensibility

Third-party analyzers can register under the `agentsl.analyzers` entry-point group. Plugins are opt-in (`--plugins`) because importing a plugin executes installed Python code. A plugin needs `name`, `category`, `weight`, and `run(context)`; it should return `AnalyzerOutput`. One failed plugin is isolated from other plugin load attempts.

## Determinism

Finding fingerprints include rule identity, normalized relative source path, and stable evidence identity, not line numbers. Moving code does not automatically make a finding new. Some rules provide an explicit occurrence identity to distinguish multiple similar matches in one file. Report timestamps and advisory lookup data are expected to vary.

## Report compatibility

The JSON report has a `schema_version`; current output is `1.2`. The reader retains compatibility with supported earlier versions `1.0` and `1.1`. The machine-readable JSON Schema lives in [`schemas/scan-report.schema.json`](../../schemas/scan-report.schema.json). See [report schema documentation](../report-schema.md).
