# Contributing

Thanks for helping improve AgentSecurityLab. Contributions should improve detection quality, safety, reproducibility, or developer experience.

## Before opening a pull request

1. Open an issue or discussion for substantial changes.
2. Add a synthetic fixture for each new detection rule.
3. Add positive and negative tests to demonstrate intended behavior and likely false positives.
4. Include rule semantics, confidence rationale, severity rationale, and remediation guidance.
5. Add both a positive fixture and a difficult benign counterexample; never tune a rule only against its positive example.
6. Do not include real credentials, personal data, exploit targets, or proprietary agent prompts.
7. Update docs, changelog, and the support/limitations sections when behavior changes.

## Development setup

```bash
python -m venv .venv
python -m pip install -e ".[dev]"
python -m pytest --cov=agentsl --cov-report=term-missing --cov-fail-under=75
python -m agentsl benchmark
ruff check agentsl tests
```

## Analyzer design guidelines

- Never import or execute code from the audited project.
- Reuse the bounded `ProjectContext` readers rather than opening arbitrary paths.
- Keep evidence short and redact secrets.
- Prefer high-confidence, narrow rules over broad, noisy pattern matching.
- Do not label a package vulnerable unless an advisory source and affected-version comparison support that claim.
- Return an analyzer status of `not_assessed` when the required asset type is absent; do not imply that it was assessed.
- Any parser failure, skipped input or exhausted safety limit that affects coverage must remain visible as an incomplete assessment.
- Keep runtime or network tests opt-in; the default scan must not execute target project code or contact target MCP servers.
- Ensure report output remains deterministic apart from timestamps and measured duration.

## Pull requests

Use a clear title, describe user impact, list tests run, and note any limitations or compatibility changes. All CI checks must pass.

## CI and release security

- Keep GitHub Actions pinned to full commit SHAs; retain the upstream release tag in a comment for reviewability.
- Review Dependabot action updates rather than disabling them; do not merge a SHA update without checking its upstream release and permissions.
- Keep build/test jobs read-only. Grant `contents: write` only to the isolated release-publishing job.
- Do not add credentials or privileged workflow steps to jobs that execute untrusted pull-request code.
