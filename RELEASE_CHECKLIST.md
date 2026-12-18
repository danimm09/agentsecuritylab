# Public release checklist — AgentSecurityLab 0.2.0

This checklist is for publishing the repository as an **alpha**. It does not imply that a GitHub or PyPI release has already been published.

## Before pushing the repository

- [ ] Confirm the GitHub repository slug and update `project.urls`, badges and SARIF `informationUri` if it differs from `danimm09/agentsecuritylab`.
- [ ] Review the entire source tree for personal data, private endpoints, real credentials, customer code and generated reports.
- [ ] Run `python -m pip install -e ".[dev]"` and `ruff check agentsl tests`.
- [ ] Run `python -m pytest --cov=agentsl --cov-report=term-missing --cov-fail-under=75` (the 0.2.0 suite has 66 tests).
- [ ] Review `RELEASE_AUDIT.md` and confirm all environment-specific checks are complete in GitHub CI.
- [ ] Run `agentsl benchmark` and review case-level output, not only aggregate metrics.
- [ ] Install the built wheel in a clean virtual environment and run `agentsl --version` and `agentsl benchmark` outside the source checkout.
- [ ] Validate an example JSON report against `schemas/scan-report.schema.json`; verify Markdown and HTML reports handle hostile imported strings as text.
- [ ] Review the HTML report locally and verify that untrusted report strings render as text.
- [ ] Build and smoke-test the optional Docker image in an environment that supports Docker.
- [ ] Review the limitations in `README.md`, `SECURITY.md`, the threat model and the analyzer reference.
- [ ] Confirm the synthetic benchmark cases contain no real credentials and remain synchronized using `python scripts/sync_benchmark.py`.

## GitHub repository settings

- [ ] Set the repository description and topics: `ai-agents`, `mcp`, `security`, `static-analysis`, `python`, `agent-skills`.
- [ ] Ensure `LICENSE`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md` and `SECURITY.md` are visible.
- [ ] Enable private vulnerability reporting / security advisories where available.
- [ ] Protect the default branch and require CI checks before merging.
- [ ] Review GitHub Actions permissions and enable CodeQL alerts.
- [ ] Verify the CI matrix across Python 3.11–3.13 on Linux, Windows and macOS.
- [ ] Add a project website or documentation link only after one exists.

## First public alpha release

- [ ] Push the reviewed source to the confirmed GitHub repository.
- [ ] Wait for CI and CodeQL to complete; resolve failures rather than bypassing them.
- [ ] Create and push the annotated tag `v0.2.0` only after the release commit is final.
- [ ] Review the generated wheel, source distribution and `SHA256SUMS.txt` attached by the release workflow.
- [ ] Publish a GitHub Release titled `AgentSecurityLab 0.2.0 — Alpha` with the limitations and known gaps clearly stated.
- [ ] Do not claim dynamic MCP testing, live server probing, complete taint analysis, independent benchmark validation or security certification.
- [ ] Consider PyPI publication only after package metadata, name availability, provenance and release process have been reviewed.

## Suggested release notes

AgentSecurityLab 0.2.0 is an alpha local-first static auditing tool for AI agent projects, MCP tool-definition exports, Agent Skills, permissions, secrets, selected dependencies, memory configuration and selected container/Kubernetes controls. It adds MCP definition integrity baselines, a static capability inventory, structured report validation, SARIF and SBOM exports, optional OSV lookups, reproducible synthetic fixtures and cross-platform CI.

The release does not connect to live MCP servers, execute target agents, prove exploitability, establish effective runtime permissions, or provide a calibrated security score. Its benchmark is synthetic, self-authored and not independently validated.
