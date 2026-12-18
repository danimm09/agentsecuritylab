# Security Policy

## Supported versions

During alpha development, security fixes are applied to the latest version on the default branch. Stable release support windows will be defined before 1.0.

## Reporting a vulnerability

Do not create a public issue containing exploit details, credentials, private source code, or sensitive report output. Use GitHub's private vulnerability reporting feature when enabled for the repository. If it is unavailable, contact the maintainers through a private channel listed in the repository profile.

Please include:
- Affected version/commit and environment.
- A concise impact statement.
- Reproduction steps using a synthetic or authorized target.
- Relevant logs with credentials and personal data removed.

Do not test against systems you do not own or have explicit permission to assess.

## Security expectations

- Default scans must not execute target project code.
- Parsers must enforce file-count and file-size limits.
- Symlinks and paths escaping the selected root must not be followed.
- Reports must not include detected secret values.
- HTML reports must escape all project-controlled content.
- Optional plugins are trusted installed Python code and must be clearly disclosed.
- Dynamic adapters must be opt-in and must document their own isolation, network, timeout, and data-retention behavior.

## Scope and limitations

AgentSecurityLab is an alpha static analysis tool. A finding is an indicator requiring review, not a penetration-test result. A clean report does not establish that an agent is secure.
