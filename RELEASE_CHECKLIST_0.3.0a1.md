# Release checklist — AgentSecurityLab 0.3.0a1 candidate

This checklist is for publishing a reviewed alpha candidate. The code in this workspace is not on GitHub until the maintainer pushes it.

## Before publishing

- [ ] Review the complete diff against the previous public commit.
- [ ] Run `python -m pip install -e ".[dev]"` in a network-enabled clean environment.
- [ ] Run `ruff check --output-format=github agentsl tests` (not run in the current container).
- [x] Run `python -m pytest -vv --cov=agentsl --cov-report=term-missing --cov-fail-under=75`.
- [x] Run `python -m agentsl benchmark` and inspect the case-level result.
- [x] Run a scan of `examples/vulnerable-agent` and verify all output formats.
- [x] Run the repository self-scan with intentional vulnerable demos, benchmark fixtures and fake-secret tests excluded; verify the complete-scan policy and severity gate.
- [x] Rebuild wheel and sdist; install the wheel in a clean environment without optional dependencies.
- [x] Verify `agentsl --version`, installed `agentsl benchmark`, and the CLI exit code for incomplete scans.
- [ ] Run the GitHub Actions matrix on Ubuntu, Windows and macOS with Python 3.11–3.13.
- [ ] Review CodeQL and dependency alerts.
- [ ] Build and run the Docker image where Docker is available.
- [ ] Review generated reports for paths, secrets and sensitive content before sharing them.
- [ ] Obtain independent review of new detection behavior and benchmark cases before making performance claims.

## GitHub publication

- [ ] Push to `main` and require all CI checks to pass.
- [ ] Confirm the default branch and repository metadata.
- [ ] Create a pre-release tag only after remote checks are green.
- [ ] Publish pre-release notes that state the static-analysis scope and limitations.
- [ ] Do not claim real-world precision/recall from the self-authored 38-case corpus.

## Adoption and discoverability

- [ ] Add a short terminal demo recording using the bundled synthetic project.
- [ ] Enable GitHub Discussions for usage/design questions if maintainers can moderate them.
- [ ] Add repository topics: `ai-agents`, `mcp`, `security`, `static-analysis`, `python`, `agent-skills`, `supply-chain`.
- [ ] Publish a concise comparison of what is and is not covered; avoid unsubstantiated competitor claims.
- [ ] Respond to issues, triage false positives, and accept external fixtures only with clear provenance and permission.

