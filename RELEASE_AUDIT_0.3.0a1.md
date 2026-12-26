# Local verification record — AgentSecurityLab 0.3.0a1

Status: **local candidate; not published**. The report records checks run in the current development container and does not imply remote CI success or independent security validation.

## Verified locally

| Check | Result |
|---|---:|
| Automated tests | 107 passed |
| `agentsl/` test coverage | 81.80% |
| Required coverage threshold | 75% |
| Python bytecode compilation | Passed |
| Wheel + source distribution | Built locally; sdist includes benchmark corpus and GitHub workflows |
| Clean wheel install (no optional dependencies) | Passed in a fresh venv; no PyYAML installed; CLI and benchmark worked |
| Repository self-scan | Complete; 0 critical/high findings, 54% weighted category coverage (`partial`); labs/tests excluded; no read errors or truncation |
| Synthetic benchmark | 38/38 cases passed; 28 TP, 0 FP, 0 FN on the bundled synthetic corpus only; also passed from clean wheel install |
| Ruff | Not executed: tool unavailable and package index inaccessible in this environment |
| GitHub Actions / CodeQL | Not executed remotely |
| Windows and macOS matrix | Not executed locally |
| Docker build/run | Not executed in this environment |
| Independent detection evaluation | Not performed |

## Candidate changes

- Strict JSON parsing rejects duplicate object keys and non-standard constants in supported configuration, report, baseline and benchmark inputs.
- Duplicate or invalid MCP, permission and memory configuration is surfaced as an analyzer error and marks assessment coverage incomplete.
- YAML Compose/Kubernetes parsing rejects duplicate mapping keys and reports parser/alias-limit failures instead of silently treating them as a clean structured assessment.
- File reads are cached and bounded, and unreadable text files, skipped symlinks and scan limits are reflected in incomplete assessment state.
- Secret rules cover additional common provider formats and redact matched credentials from finding evidence/fingerprints.
- Dependency inventory covers nested local requirements includes, npm, pnpm, Yarn, Bun text lockfiles and Python lockfiles; OSV lookups are opt-in, capped at 1,000 exact-version components, batched, response-size-limited and time-bounded.
- Suppression matching is indexed by fingerprint/rule to avoid repeated full scans of large baselines. Comparisons reject incomplete scans, and MCP integrity baselines refuse truncated discovery or malformed MCP-named JSON to prevent false resolution/removal claims.
- Repository self-scan policy now requires a complete assessment, forbids suppressed findings, and excludes only deliberate vulnerable demos, synthetic benchmark fixtures and fake-secret tests.
- Requirement URL fragments such as `#sha256=` are preserved when stripping pip comments.
- CI runs a Python 3.11–3.13 × Ubuntu/Windows/macOS test matrix, Ruff, benchmark and distribution smoke tests. GitHub Actions are pinned to immutable commit SHAs and Dependabot is configured to propose weekly updates. Release compilation/testing is read-only; a separate least-privilege job publishes verified build artifacts with the GitHub CLI. The repository self-scan explicitly excludes its intentionally vulnerable demo, self-authored benchmark fixtures, and fake-secret test fixtures.
- The Ruff configuration excludes authored benchmark/example payloads from source linting while keeping their regression behavior under tests.

## Important limitations

- The benchmark remains a small, self-authored set of 38 synthetic cases (28 positive labels and 10 benign cases). It is not an independent evaluation set and does not establish real-world precision, recall or security coverage.
- Secret detectors are pattern-based and can miss custom, encoded, split or newly introduced credentials; they can also produce false positives.
- Static analysis does not prove runtime authorization, MCP server identity, exploitability, prompt-injection resistance or absence of vulnerabilities.
- The current container did not have Ruff and could not reach the package index; therefore the Ruff step remains pending for GitHub Actions. The release workflow itself was parsed and reviewed locally but has not been executed on GitHub Actions.
- This local workspace has not been pushed to GitHub. All remote CI, release and adoption indicators must be checked after publication.

- A score is conditional on the categories actually assessed. Reports now display a separate coverage band (`broad`, `partial`, or `limited`) beside the numerical score; a high conditional score with partial category coverage must not be interpreted as a complete security guarantee.
