# Release engineering audit — AgentSecurityLab 0.2.0

Date: 2026-12-18  
Release status: **alpha candidate; local verification completed, remote CI not yet run**

This document records the checks executed in the development environment. It is not a security certification or an independent review.

## Findings from the 0.1.0 review addressed in 0.2.0

- Imported JSON reports are validated against the internal report model before rendering or comparison; non-standard/non-finite JSON values are rejected.
- HTML reports escape project-controlled values, serialize embedded data safely for script context, use a nonce-based Content Security Policy, and write outputs atomically.
- Markdown reports escape untrusted inline text to prevent raw-HTML, link and table injection.
- Coverage is based on successfully completed analyzers with applicable assets. Irrelevant JSON no longer makes permissions appear assessed; unavailable categories remain explicitly unassessed.
- Explicit CLI values override `.agentsl.toml`; discovery applies bounded file-count, directory-entry, directory-count, depth, per-file and total-byte limits. Symlinks are skipped/rejected.
- Finding fingerprints remain stable when line numbers move. Cross-file findings are not merged into speculative attack chains; current correlation is a same-file co-location review signal only.
- MCP integrity baselines validate their schema and hashes, constrain source paths, and account for duplicate definitions.
- Plugin loading is opt-in and individual plugin failures are isolated. Plugin category weights are included in coverage/scoring weights.
- Dependency inventory covers the documented supported Python and Node manifests/lockfiles; OSV lookups are opt-in and transmit only package identity/version data.
- Structured Compose/Kubernetes checks use PyYAML SafeLoader with bounded aliases when the `yaml` extra is installed; the scanner retains a bounded heuristic fallback without that extra.
- MCP review includes `.mcp.json`, exported tool metadata, duplicate/missing schemas and structural checks for MCP input schemas against the 2026-07-28 tools specification. It does not claim complete JSON Schema validation.
- Agent Skills and selected memory configuration indicators, static capability graph, MCP tool-definition hash baselines, suppressions with expiry, SARIF and CycloneDX/SPDX inventory exports, and a synthetic regression benchmark are included.

## Local verification performed

| Check | Result |
|---|---|
| Automated tests | **66 passed** |
| Coverage of `agentsl/` | **79%** in the local test run |
| Python bytecode compilation | Passed |
| Synthetic benchmark | **22 cases; no analyzer errors** |
| Benchmark fixture metrics | 13 TP, 0 FP, 0 FN on this authored corpus only |
| JSON report schema | Validated against `schemas/scan-report.schema.json` |
| Report generation | HTML, JSON, Markdown, SARIF, graph, CycloneDX and SPDX files generated; JSON outputs parsed successfully |
| Wheel build | Passed |
| Source distribution build | Passed; includes tests, docs, schema and benchmark sources |
| Clean wheel install | Passed in a fresh virtual environment without installing optional dependencies |
| Installed CLI | `agentsl --version` and packaged `agentsl benchmark` passed outside the source tree |
| Self-scan of implementation | 0 findings in the selected source scan; scan exclusions and 54% coverage mean this is not proof of security |

The benchmark is synthetic, self-authored and deliberately small. Its precision/recall/F1 describe only those fixtures; they are not real-world detection estimates. The source coverage percentage is a test coverage metric, not scanner coverage.

## Checks not executed in this environment

- Ruff linting: Ruff was not installed, and a network install was unavailable. CI is configured to run it.
- GitHub Actions matrix: not run locally. The repository workflow defines Python 3.11–3.13 on Ubuntu, Windows and macOS.
- CodeQL: configured in GitHub Actions; no remote GitHub run has been observed.
- Docker image build/run: Docker was not available locally.
- OSV live query: not executed; it remains opt-in and network-dependent.
- Independent security assessment and third-party benchmark labeling: not performed.

## Known product limitations

- The product is static-first. It does not connect to live MCP servers, execute target agents or skills, test OAuth or runtime authorization, or prove exploitability.
- It does not provide complete interprocedural taint/data-flow analysis, comprehensive framework coverage or a hardened sandbox for arbitrary target execution.
- Dependency inventory is limited to the manifests and formats listed in `docs/analyzers/overview.md`; it is not a fully resolved build SBOM.
- The capability graph records observed assets and declarations, not effective privileges or runtime reachability.
- The Agent Security Score is an experimental triage heuristic and is not calibrated against incidents or independent evaluation data.

## Required before the public GitHub release

1. Confirm that `danimm09/agentsecuritylab` is the intended public repository slug (or update metadata/badges/SARIF URL).
2. Review the final source tree and generated distribution contents for personal data, real credentials or proprietary material.
3. Push the release candidate and require CI, lint and CodeQL to pass on GitHub; resolve failures rather than bypassing them.
4. Review the release wheel, source distribution and generated checksums from the tagged workflow.
5. Publish as **AgentSecurityLab 0.2.0 Alpha**, retaining the limitations above. Do not market it as a stable security certification or a dynamic MCP testing platform.

See [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md) for the full publishing procedure.


## Current repository status — 2026-12-30

The sections above are a historical record of the 0.2.0 engineering audit; they are not the current release checklist or a claim that 0.2.0 was published.

- Current package version on the reviewed release branch: `0.3.0a1` (alpha; not published).
- The public canonical repository is `danimm09/agentsecuritylab`.
- `uv.lock` is committed; CI and tagged release builds use `uv sync --locked --extra dev` to keep the Python build/test environment reproducible.
- The focused cross-platform hardening change is tracked in [PR #6](https://github.com/danimm09/agentsecuritylab/pull/6). Its reviewed revision passed the GitHub Actions Linux, Windows and macOS matrix for Python 3.11–3.13, Ruff, CodeQL, and the repository's own static scan.
- CI now checks that `agentsl.__version__` matches `project.version` in `pyproject.toml`; the release workflow repeats this validation before building a tagged release.
- The branch and PR still need to be merged into `main`; no GitHub Release or PyPI publication has been made by this work.
- Private vulnerability reporting, final repository settings, and a final release-tag review remain maintainer-side release gates.

The synthetic benchmark remains a regression fixture, not an independently validated detection-accuracy study. No clean scan or score should be described as a security certification.
