# Changelog

All notable changes to AgentSecurityLab are documented here.

## [Unreleased]

### Fixed
- Resolve Python execution calls by lexical scope and statically visible imports; distinguish object methods from builtins and report Python parse failures as incomplete coverage.
- Include PEM/SSH private-key assets in default secret discovery and avoid suppressing real credentials merely because they contain placeholder substrings.
- Scope agent-memory controls to their declaration, restrict root Skill asset ownership, and improve YAML/TOML permission and nested Kubernetes/Docker analysis.
- Mark failed analyzer categories as incomplete and preserve MCP package-runner and inventory precision for scoped npm packages.
- Normalize scanned UTF-8 newlines so file metrics and evidence locations remain stable across operating systems.
- Keep HTML escaping tests portable on Windows and avoid embedding credential-shaped test fixtures as literal source strings.
- Enforce equality between `pyproject.toml` package metadata and `agentsl.__version__` in CI and tagged release builds.

### Documentation
- Update the quick start to clone the canonical repository and install the optional YAML parser extra for full Compose/Kubernetes parsing.
- Add an explicit 0.3.0a1 alpha checklist; retain the old 0.2.0 audit as historical engineering evidence.

### Added
- Report-level policy-as-code gate via `agentsl gate`, with TOML severity, coverage, completeness, denied-rule and finding-count checks.
- Source-linked capability graph coverage for structured JSON/YAML/TOML permission declarations, stable MCP tool-definition IDs, and Skill asset relationships.
- MCP hidden-Unicode metadata detection and bounded structural JSON Schema traversal.
- Strict JSON duplicate-key and non-standard-constant rejection across supported project configuration, reports, baselines, and benchmark inputs.
- Dependency inventory for pnpm, Yarn, and Bun text lockfiles, plus bounded local requirements includes and capped, time-budgeted OSV batches.
- Per-scan bounded file-read and derived-inventory caches, explicit read/symlink diagnostics, and analyzer-level parse diagnostics.
- A dedicated release audit, candidate checklist, pull-request review template, and weekly Dependabot updates for pinned GitHub Actions.
- Explicit weighted coverage bands beside the conditional security score.

### Fixed
- Reject ambiguous duplicate JSON/YAML keys and mark affected analyzer coverage incomplete instead of silently choosing a value.
- Preserve URL integrity fragments such as `#sha256=` when parsing pip requirements comments.
- Index suppression entries by fingerprint/rule to avoid quadratic matching on large baselines.
- Keep intentionally excluded symlinks out of incomplete-scan diagnostics.
- Restore the HTML report renderer and validate numeric category weights consistently across report readers and renderers.
- Mark scans as incomplete when discovery is truncated, filesystem entries cannot be inspected, or analyzers fail; withhold the final score and fail the CLI by default.
- Prevent finding-suppression and MCP integrity baselines from being created from incomplete discovery; reject malformed MCP export JSON during baseline creation/verification.
- Refuse comparisons involving incomplete reports so partial scans cannot be presented as resolved findings.
- Discover common hidden credential files, including `.env.*`, `.npmrc`, `.pypirc`, `.netrc`, and `.git-credentials`.
- Inspect tool definitions nested in MCP server inventories and align synthetic fixtures with the supported detection rules.
- Make benchmark failures include false positives, false negatives, analyzer errors, and incomplete fixture scans; synchronize the packaged corpus.
- Remove the scan workflow's error-swallowing shell fallback while retaining report artifacts for diagnosis.
- Isolate release publishing into a minimal-permission job and pin GitHub Actions to immutable commit SHAs.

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
- A 38-case self-authored synthetic regression corpus with per-rule and micro precision/recall/F1 metrics and explicit limitations.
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
