# CI and CodeQL workflow hardening

This package updates the GitHub Actions configuration used by AgentSecurityLab.

## Changes

- CI runs on pushes to `main`, pull requests targeting `main`, and manual dispatches. It no longer runs a second workflow for every push to a Dependabot feature branch.
- The full test matrix remains enabled for Ubuntu, Windows, and macOS with Python 3.11, 3.12, and 3.13.
- The coverage threshold (75%) is enforced in one canonical environment (Ubuntu + Python 3.13). Other matrix jobs run the full tests without a platform-dependent coverage threshold, so a difference in platform-specific branch coverage cannot masquerade as a failing test suite.
- CLI smoke tests use `python -m agentsl`, avoiding platform-specific console-script launcher behavior.
- CI uses current major versions of checkout, setup-python, and upload-artifact.
- CodeQL uses action v4 and uploads results with the required `security-events: write` permission.
- CodeQL is skipped for Dependabot pull-request events because their token is read-only. Those PRs remain covered by CI; the merged code is scanned on the push to `main` event.
- Dependabot groups GitHub Actions updates to reduce a burst of separate PRs.
- Release automation uses the current major release action and marks releases as prereleases, consistent with the package's Alpha status.

## Important repository setting

For CodeQL results to appear in the repository's Security tab, code scanning must be available and enabled for the repository. Check **Settings → Security → Code security and analysis → Code scanning**. Do not configure a second default CodeQL setup that duplicates this advanced workflow.

## Validation notes

The source tree was tested locally on Linux with Python 3.13.5: 66 tests passed and measured coverage was 78.78%, above the configured 75% threshold. The synthetic benchmark also passed.

The local environment used for packaging did not have Ruff installed and had no network access, so the Ruff command could not be executed locally. The GitHub CI lint job will run it. This environment also cannot execute Windows or macOS runners. Therefore the cross-platform jobs must be rerun on GitHub after these files are committed; this ZIP does not claim that remote Windows/macOS jobs have already passed.
