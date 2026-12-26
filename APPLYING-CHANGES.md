# Applying the AgentSecurityLab 0.3.0a1 candidate

This archive contains a complete source snapshot **without the `.git` directory**. It does not publish changes or modify the GitHub repository by itself.

## Safest way to apply it to your existing clone

1. Make a backup or create a new branch in your local `agentsecuritylab` clone.
2. Extract this archive into the existing clone, allowing files to be replaced, but do not delete or replace the clone's `.git` directory.
3. Review `git status` and `git diff` before staging anything. Pay particular attention to workflows, the benchmark fixtures, report schema and CLI behavior.
4. Create a fresh virtual environment and install development dependencies with `python -m pip install -e ".[dev]"`.
5. Run `python -m pytest -vv --cov=agentsl --cov-report=term-missing --cov-fail-under=75`, `python -m agentsl benchmark`, and `ruff check --output-format=github agentsl tests`.
6. Push a branch and inspect the real GitHub Actions, CodeQL, dependency and self-scan results before merging or tagging a release.

The local candidate passed 107 tests and 81.80% coverage in the supplied environment. Ruff and remote CI have not been executed here. The included benchmark is synthetic and self-authored; its results are not a real-world detection guarantee.
