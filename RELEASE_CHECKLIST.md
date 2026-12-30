# Release checklist — AgentSecurityLab 0.3.0a1 (alpha)

Current candidate: `0.3.0a1`, as declared in `pyproject.toml` and `agentsl.__version__`.

**Release state:** public source repository; no GitHub Release or PyPI publication has been created.

## Verified on the review branch

- [x] Canonical public repository is `danimm09/agentsecuritylab`.
- [x] `uv.lock` generated from `pyproject.toml`; CI and tagged release builds use `uv sync --locked --extra dev`.
- [x] Apache-2.0 license, security policy, contribution guide, code of conduct, and issue templates are present.
- [x] Cross-platform GitHub Actions matrix passed on Ubuntu, Windows, and macOS with Python 3.11–3.13 for the reviewed PR revision.
- [x] Ruff, CodeQL, package build/smoke test, synthetic benchmark, and the repository self-scan passed on the reviewed PR revision.
- [x] Release workflow checks that the tag matches `pyproject.toml` and that the installed module version matches package metadata.
- [x] README and security policy explicitly describe static-analysis scope and limitations.

## Required before merging and publishing

- [ ] Review the complete diff of [PR #6](https://github.com/danimm09/agentsecuritylab/pull/6), then merge it into `main` only while all required checks are green.
- [ ] Inspect the final source tree and distributions for personal data, private endpoints, real credentials, customer code, and generated reports.
- [ ] Enable GitHub private vulnerability reporting in repository Security settings and verify the reporting route.
- [ ] Verify the actual tagged commit is the reviewed `main` commit and rerun CI, CodeQL, and the self-scan on that exact commit.
- [ ] Review the built wheel, source distribution, and `SHA256SUMS.txt` from the tagged workflow.
- [ ] Confirm package-name availability and provenance requirements before any optional PyPI publication.

## First GitHub alpha release

After every required item above is complete:

1. Confirm `pyproject.toml` and `agentsl.__version__` both say `0.3.0a1`.
2. Create and push the annotated tag `v0.3.0a1`.
3. Let `.github/workflows/release.yml` run its tests, benchmark, Ruff, wheel smoke test, and checksum generation.
4. Review the generated GitHub prerelease and attached files.

The release must be described as a **static-analysis alpha**. Do not claim live MCP probing, dynamic agent execution, complete taint analysis, independent benchmark validation, or security certification.
