# Roadmap

A milestone is complete only when implementation, tests, documentation, and limitations are committed and validated. This is a direction and does not imply a release date.

## 0.1.x — Alpha foundation (complete)
- [x] Local scan engine and bounded project discovery.
- [x] Static analyzers for supported MCP, permission, secret, configuration, dependency, prompt, and tool-execution patterns.
- [x] JSON, standalone HTML, Markdown and SARIF output.
- [x] Initial coverage-aware score, comparison and plugin contract.

## 0.2.0 — Static analysis quality (implemented; alpha)
- [x] Strict versioned report parsing and safe HTML rendering.
- [x] CLI-over-config precedence, bounded filesystem reads and safer exclusions.
- [x] Stable location-independent fingerprints and same-file review-signal correlation.
- [x] Expiring, reasoned finding suppressions.
- [x] MCP tool definition inventory, integrity baseline, additions/removals/changes and duplicate-aware comparison.
- [x] Agent/skill/MCP capability inventory with conservative edge semantics.
- [x] Agent Skills, memory-configuration and extended Docker/Kubernetes indicators.
- [x] Supported dependency inventory, optional OSV exact-version lookup and CycloneDX/SPDX exports.
- [x] Synthetic rule regression corpus and per-rule metrics.
- [x] Cross-platform CI matrix, CodeQL workflow, release build verification and dependency update automation.

## 0.3 — Dynamic test integrations (future)
- [ ] Define a versioned adapter API and separate dynamic-result schema.
- [ ] Add timeout, rate, cost, network and data-retention controls at the adapter boundary.
- [ ] Provide isolated mock MCP servers and deterministic tool-call scenarios.
- [ ] Add framework adapters only after authorization, isolation and reproducibility controls exist.
- [ ] Keep live-target tests opt-in and separate from static scans.

## 0.4 — Ecosystem and developer workflow (future)
- [ ] VS Code extension for viewing local findings.
- [ ] GitLab CI templates and additional CI examples.
- [ ] Further MCP transport/configuration and framework-specific support.
- [ ] Expand the public synthetic corpus and invite independent labeling/review.
- [ ] Performance profiling and large-repository tests.

## 1.0 — Stable release criteria
- [ ] Documented support and compatibility policy.
- [ ] Independently reviewed rule benchmark with representative real-world cases and published methodology.
- [ ] Stable report schema and migration policy.
- [ ] Reviewed security model, threat model and dependency policy.
- [ ] Reproducible installation/release tests on Windows, macOS and Linux.
- [ ] No known critical defects in core scanning, report generation or plugin loading.
- [ ] Dynamic capabilities clearly separated from static indicators.

## Non-goals
- Replacing professional penetration testing or product security review.
- Claiming complete detection of prompt injection or agent vulnerabilities.
- Running arbitrary target code during a default scan.
- Requiring cloud accounts, telemetry or paid model APIs.
- Treating a single score as proof that an agent is secure.
