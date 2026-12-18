# Changelog

All notable changes to AgentSecurityLab are documented here.

## [0.2.0] - 2026-12-18

### Security and correctness
- Validate report JSON and capability graph structures before rendering or comparison; reject non-finite numeric values.
- Escape all project-controlled HTML content, safely encode embedded report JSON, apply a restrictive report Content Security Policy, and write report files atomically.
- Correct CLI-over-`.agentsl.toml` precedence and strengthen config validation, filesystem depth/byte limits, hidden-directory handling, and symlink rejection.
- Count only completed, applicable analyzer coverage; make unassessed categories visible rather than treating missing coverage as safe.
- Stabilize finding fingerprints across line movement and constrain correlation to same-file co-location review signals.
- Validate and bound suppression and MCP integrity baseline files; preserve duplicate definition counts.
- Continue loading independent third-party analyzer plugins when another plugin fails, while keeping plugins opt-in.

### Added
- MCP tool definition inventory, missing-schema/invalid-schema/duplicate/poisoning indicators, `.mcp.json` discovery, and reviewed SHA-256 integrity baseline create/verify commands.
- Conservative agent/MCP/skill/declared-permission capability graph and dedicated JSON graph export.
- Optional PyYAML SafeLoader-based Compose/Kubernetes structure checks with a bounded alias count; line-level fallback remains available without the `yaml` extra.
- Agent Skills and memory-configuration review indicators; additional Docker/Compose/Kubernetes checks.
- Extended Python/Node dependency inventory, opt-in OSV exact-version lookup, CycloneDX and SPDX SBOM exports.
- A 22-case synthetic regression corpus with per-rule and micro precision/recall/F1 metrics and explicit limitations.
- Documentation for MCP tool integrity, report schema, benchmark design, architecture, score, threat model and a public release checklist.
- Cross-platform CI with a 75% source-coverage gate, CodeQL analysis, Dependabot configuration, and release artifact verification workflow.

### Limitations
- Alpha release. Dynamic agent execution tests, live MCP protocol interrogation, full taint/data-flow analysis, comprehensive framework coverage, and a hardened execution sandbox are not included.
- Benchmark metrics apply only to the bundled self-authored synthetic fixtures and are not estimates of real-world detection quality.

## [0.1.0] - 2026-12-18

### Added
- Initial local-first Python CLI and bounded, non-executing project discovery.
- Static analyzers for supported MCP, permission, secret, configuration, dependency, prompt, and tool-execution patterns.
- Normalized finding model, analyzer status reporting, cautious deduplication, cross-analyzer review signals, and an initial coverage-aware Agent Security Score.
- JSON, standalone HTML, Markdown, and SARIF 2.1.0 report output.
- JSON audit comparison, analyzer plugin contract, controlled scenario descriptions, and synthetic vulnerable example project.
- Initial tests, documentation, threat model and GitHub Actions CI workflow.
