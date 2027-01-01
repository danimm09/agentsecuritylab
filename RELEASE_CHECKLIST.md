# Release checklist — AgentSecurityLab 0.3.0a1 (alpha)

Current candidate: \`0.3.0a1\`, as declared in \`pyproject.toml\` and \`agentsl.__version__\`.

**Release state:** alpha source repository. No stable 1.0 release is approved by this checklist. Complete release publication must be verified against the actual tagged commit.

## Verified baseline

The Phase 4 review commit \`03c0fe6e9405e0c7bd1eee0174ff60e3e6a783f5\` passed:

- [x] GitHub Actions test matrix: Ubuntu, Windows and macOS with Python 3.11, 3.12 and 3.13 (9/9).
- [x] Ruff lint.
- [x] Package build and installed-wheel smoke test.
- [x] Synthetic regression benchmark (48 cases at that reviewed revision).
- [x] Repository self-scan and policy gate.
- [x] CodeQL.
- [x] Dependency audit in CI.

Phase 5 extends the benchmark with bounded ephemeral synthetic fixtures and release-readiness documentation. These changes must pass their own CI before they can replace the verified Phase 4 baseline. A prior green commit does not validate later source changes.

## Required before merging the hardening work

- [ ] Review the complete diffs and rationale of PRs #7, #8, #9, #10 and the Phase 5 PR.
- [ ] Ensure all checks are green on the latest head of every PR that will be merged. Do not rely on checks from an earlier commit.
- [ ] Confirm the benchmark's source manifest and packaged manifest are byte-for-byte identical and the wheel contains the packaged corpus.
- [ ] Confirm the benchmark reports rule coverage and identifies any rule without a positive fixture or a dedicated integration test.
- [ ] Review generated reports and all fixtures for real credentials, personal data, private endpoints, customer code, and accidental artifacts.
- [ ] Enable branch protection for \`main\` and require the complete CI matrix, CodeQL and repository policy gate. The baseline branch-protection state was observed disabled; verify the live setting in GitHub before merging.
- [ ] Verify GitHub private vulnerability reporting is enabled and test the documented reporting route.
- [ ] Review security disclosure, contribution, issue and pull-request templates for accuracy and ownership.

## Required before publishing the alpha

- [ ] Merge only reviewed PRs after their required checks pass.
- [ ] Re-run CI, CodeQL, benchmark, dependency audit and repository self-scan on the exact final \`main\` commit.
- [ ] Confirm version parity between \`pyproject.toml\`, \`agentsl.__version__\`, wheel metadata and the intended tag.
- [ ] Build wheel and source distribution from the tagged commit; inspect their contents and generated checksums.
- [ ] Verify the tag points to the reviewed commit and inspect any available build provenance/attestation.
- [ ] Review release notes and clearly describe static-analysis scope and limitations.
- [ ] Only after those checks, create the annotated alpha tag and publish the GitHub prerelease.
- [ ] Evaluate PyPI name availability and publication/provenance requirements separately; PyPI publication is optional.

## Requirements before a stable 1.0 release

- [ ] No known critical/high self-scan findings, and every remaining exception has an explicit owner, reason and expiry.
- [ ] Complete cross-platform CI and security workflows on the release commit.
- [ ] Every built-in rule has a positive fixture plus benign/near-miss coverage, or a documented integration-test rationale for rules requiring external data (for example OSV).
- [ ] An independently labeled evaluation corpus exists, with blind labeling, adjudication, published methodology and limitations. The self-authored corpus is not independent evidence.
- [ ] Precision/recall claims are supported by that independent evaluation and are not inferred from synthetic regression fixtures.
- [ ] Threat model, supported ecosystems, analyzer coverage, safe-scanning boundaries and known limitations are current.
- [ ] Repository branch protection and vulnerability reporting are confirmed enabled.

## Release description constraints

Until live MCP and runtime capabilities actually exist and have been independently tested, describe AgentSecurityLab as a **local, non-executing static-analysis alpha**. Do not claim live MCP probing, dynamic agent execution, complete taint analysis, independent benchmark validation, exploitability proof or security certification.
