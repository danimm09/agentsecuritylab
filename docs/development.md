# Development guide

## Setup

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
# Optional: parser-based Compose and Kubernetes checks are included in [dev].
# End users can install only this parser with: python -m pip install "agentsecuritylab[yaml]"
```

## Local checks

```bash
ruff check agentsl tests
python -m pytest --cov=agentsl --cov-report=term-missing --cov-fail-under=75
agentsl benchmark
agentsl scan examples/vulnerable-agent --output-dir .demo-report
python -m build
```

## Policy gate smoke test

The bundled `examples/vulnerable-agent` is intentionally non-compliant. After scanning it, the strict policy gate should return exit code `1`:

```bash
agentsl gate .demo-report/agentsl-report.json --policy examples/policy/strict.toml
```

This is an expected negative test, not a check that should be added to a green-only local verification script.

## Engineering expectations

- Add a positive fixture for each new rule and at least one benign counterexample.
- Never put a real credential, personal data or proprietary prompt in a fixture.
- Keep evidence short and avoid including secret values.
- Bound filesystem reads and imported document sizes; malformed input should fail safely.
- Mark unassessed categories honestly and preserve CLI-over-config precedence.
- Update rule reference, schema and changelog when report behavior changes.
- Do not claim a rule proves exploitability unless it actually tests the execution path.
- Preserve report schema compatibility or document a version bump/migration.
- Treat benchmark metrics as fixture metrics and avoid marketing them as real-world precision/recall.

## Benchmark contribution workflow

1. Add a self-contained synthetic case under `benchmarks/corpus/`.
2. Add its ID, relative target path and expected rule IDs to `benchmarks/manifest.json`.
3. Add both positive and benign variants for a rule family where practical.
4. Run `agentsl benchmark` and inspect per-case false positives/negatives.
5. Copy the updated manifest/corpus to `agentsl/data/benchmark/` so the installed wheel contains the same default corpus.
6. Document corpus scope and known blind spots in `docs/benchmark.md`.

## Release checklist

- [ ] `ruff check agentsl tests` passes.
- [ ] `python -m pytest` passes on Python 3.11, 3.12 and 3.13.
- [ ] `agentsl benchmark` completes with no analyzer errors.
- [ ] Wheel and sdist build from a clean checkout.
- [ ] Install the wheel into a clean virtual environment and run `agentsl --version`, `agentsl --help` and `agentsl benchmark` outside the source tree.
- [ ] Review the generated README, schema, CLI help and report examples.
- [ ] Check the release artifact, license, citation, changelog and supported limitations.
- [ ] Follow [`RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md) for repository settings and the public alpha release steps.
