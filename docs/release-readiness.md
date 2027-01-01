# Release readiness and evidence

This document separates engineering evidence from release claims. A green CI run proves that the repository's declared checks passed on one commit; it does not prove that the scanner detects every attack or has independently measured real-world precision.

## Current development baseline

The Phase 4 review commit \`03c0fe6e9405e0c7bd1eee0174ff60e3e6a783f5\` passed the 9/9 operating-system/Python-version matrix, Ruff, package build and installed-wheel smoke test, repository policy gate, CodeQL and dependency audit. Its benchmark contained 48 synthetic cases and its test suite reported 180 passing tests with 81.99% coverage.

Phase 5 extends the benchmark to 49 cases and adds bounded, ephemeral generated inputs for secret-format tests. This later revision must pass its own complete CI before its evidence replaces the Phase 4 baseline. Always record the full commit SHA for the evidence being quoted.

## Detection corpus

The current manifest registers 64 rule IDs. It includes a positive fixture for 63 rules; \`ASL-DEP-003\` is the only rule without an offline positive fixture because it depends on an external OSV advisory response. Its integration path is tested with a mocked response.

The 49 cases are synthetic, authored alongside the scanner, and versioned with the source. The secret-format case assembles token-shaped strings from fragments inside an isolated temporary directory. Full token strings are not checked into the repository and no generated value is sent to any service.

The fixture coverage number answers only: “Does at least one authored positive case mention this rule ID?” It does **not** answer:
- how many code paths or variants are covered;
- whether a finding is correctly located or semantically justified;
- the prevalence of a behavior in public projects;
- real-world precision, recall or exploitability.

The current benchmark also compares rule IDs at case level. A rule can be detected somewhere in a case while a separate instance or location is still wrong. Use focused unit tests for location, evidence, confidence, benign near-misses and malformed-input behavior.

## Requirements for independent evaluation

Before making public precision/recall claims or treating the scanner as a mature security product:

1. Select a set of real, diverse, publicly available agent projects that were not used to develop rules.
2. Freeze the scanner version and rule registry before labeling.
3. Have reviewers label findings blind to scanner output; adjudicate disagreements.
4. Label false negatives as well as findings, including the absence of a detection.
5. Track rule ID, file, line/range, evidence, severity, confidence and whether the finding is actionable.
6. Publish corpus provenance, exclusions, versions, labeling protocol and limitations.
7. Report per-rule results and confidence intervals; do not hide low-volume rules in a single micro-average.
8. Keep synthetic regression tests separate from the independent evaluation data.

Do not use the scanner's own output as ground truth. Do not select only projects that the scanner already understands.

## Stable release exit criteria

A stable release should not be considered until all are true:

- Latest commit has complete green CI on all nine platform/version combinations.
- Ruff, CodeQL, package build, installed-wheel smoke test, dependency audit and repository policy gate pass on that same commit.
- Benchmark source and packaged manifests are identical, and the wheel includes the intended packaged corpus.
- Every built-in rule has a positive and benign test or a documented integration-test rationale for external-data rules.
- Independent evaluation has been completed and reviewed; any published performance metrics match the actual labeled data.
- Threat model, supported ecosystems, static/non-executing boundary and known limitations are current.
- \`main\` branch protection and required checks are enabled and verified in GitHub.
- Vulnerability reporting route, release tag, version parity, source/wheel contents and release provenance are verified.
- Release notes do not claim dynamic MCP probing, runtime policy enforcement, complete data-flow analysis or exploitability proof until those features exist and have evidence.

## What current green CI does not establish

Green CI does not provide a certification, prove security posture, prove absence of vulnerabilities, independently validate benchmark labels, or establish that a numeric score is calibrated to incidents. AgentSecurityLab remains a local-first static-analysis tool whose findings require review in the context of the target system.
