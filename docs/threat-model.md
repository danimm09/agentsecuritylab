# Threat model

## Purpose and security boundary

AgentSecurityLab reads untrusted local project files and emits security review artifacts. The default scanner does not import, install, or execute code from the target project. The tool itself still parses attacker-controlled bytes, so it must run with least privilege and current Python/runtime protections.

## Assets

- Integrity and confidentiality of the machine running AgentSecurityLab.
- Integrity of audit results, score, benchmark outputs and report artifacts.
- Credentials and sensitive values present in target repositories.
- Correctness of coverage and capability-graph claims.
- Integrity of approved MCP tool-definition baselines.

## Trust boundaries

1. The target directory and every file in it are untrusted input.
2. Imported JSON reports, baselines and benchmark manifests are also untrusted input.
3. Third-party plugins are executable Python code and are trusted only when explicitly enabled.
4. `--osv` transmits exact dependency names/versions to a third-party public API and is opt-in.
5. Generated reports may contain paths, source excerpts and security findings; treat them as sensitive.
6. The scenario adapter protocol is an integration contract, not a sandbox; adapters are external code.
7. A local MCP baseline only establishes a comparison against a previously reviewed exported definition file; it does not attest server runtime identity.

## In-scope risks and mitigations

| Risk | Mitigation | Residual limitation |
|---|---|---|
| Target code executes during scan | Scanner reads/parses text; no target import/install/exec | Parsers and runtime process untrusted bytes |
| Symlink/path traversal | Symlinks skipped; relative path checks and bounded discovery | Filesystem races/hostile mounts are not fully eliminated |
| Resource exhaustion | File count, individual size, total bytes, depth, report and manifest limits | OS-level CPU/memory/time controls still recommended |
| Report HTML injection | Strict report validation, HTML escaping, safe JSON embedding, restrictive CSP | External report viewers remain outside scanner control |
| Secret leakage | Secret analyzer redacts matched values from its evidence | Other sources may contain sensitive text; review all reports |
| MCP tool definition drift | Reviewed baseline hashes full exported tool definition objects | Server code/runtime, authentication and identity are not covered |
| False capability inference | Graph records declaration/inventory links only; does not infer reachability | Static graph remains incomplete and may miss custom formats |
| False risk-chain inference | Correlator only emits same-file co-location review signals | Co-location is not data-flow or exploitability proof |
| Plugin compromise | Plugins disabled by default; failures isolated | Enabling a plugin imports trusted local Python code |
| OSV information disclosure | No network unless `--osv` requested; only package name/ecosystem/version sent | Dependency inventory itself may be sensitive |
| Misleading clean result | Analyzer status, applicability, coverage and truncation exposed | Heuristic rules still miss vulnerabilities and create false positives |

## Out of scope

- Protecting a compromised host or Python interpreter.
- Proving absence of prompt injection, memory poisoning or agent compromise.
- Live MCP protocol probing, OAuth validation or penetration testing.
- Full interprocedural taint/data-flow analysis.
- Comprehensive dependency resolution or malware verdicts.
- Running arbitrary target code in a hardened sandbox.
- Verifying the identity, binary provenance or runtime behavior of MCP servers.

## Safe use

Run with least privilege, scan only repositories you are authorized to inspect, keep reports private, and never put real credentials in examples or benchmarks. Review MCP tool changes before accepting a new baseline. Treat every finding as a review signal and every clean scan as limited to its disclosed coverage.
