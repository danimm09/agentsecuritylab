# Policy-as-code gates

AgentSecurityLab can evaluate an existing, validated JSON scan report against a small TOML policy. The gate is intended for CI and release workflows: it turns a scan into an explicit acceptance decision without changing findings, suppressions or the scanner's severity model.

A passing gate is not proof that a project is secure. It means only that the report satisfies the configured acceptance checks.

## Example policy

Copy \`examples/policy/strict.toml\` into the repository being scanned or create your own:

\`\`\`toml
[policy]
fail_on = "high"
minimum_coverage = 80
require_complete = true
deny_rules = ["ASL-MCP-014"]
max_findings = 50
max_suppressed_findings = 0
\`\`\`

Available settings:

| Setting | Meaning |
|---|---|
| \`fail_on\` | Fail when a visible finding is at least this severity: \`critical\`, \`high\`, \`medium\`, \`low\`, or \`never\`. Unknown severity is blocking for every active threshold; only \`never\` disables severity gating. |
| \`minimum_coverage\` | Require the report's weighted analyzer-category coverage to meet a percentage from 0 to 100. This is not line or branch coverage. |
| \`require_complete\` | Reject reports whose assessment state is not \`complete\`. Defaults to true. |
| \`deny_rules\` | Reject any visible finding whose rule ID appears in this list. IDs are checked against the built-in rule registry. |
| \`max_findings\` | Optional maximum number of visible, unsuppressed findings. Use 0 for a zero-finding gate. |
| \`max_suppressed_findings\` | Optional maximum number of suppressed findings. Use 0 when a repository or release gate must reject all suppressions. |

Unknown settings, invalid values, duplicate IDs and unknown rule IDs are rejected. Policy files are limited to 64 KB, must be UTF-8 regular files, and may not be symlinks.

## Run locally

Generate the JSON report and then evaluate it:

\`\`\`bash
agentsl scan ./project --format json,sarif --output-dir ./security-report --allow-incomplete
agentsl gate ./security-report/agentsl-report.json --policy ./examples/policy/strict.toml
\`\`\`

The first command writes a report even when discovery is incomplete. The second command then fails the gate because the sample policy requires a complete assessment. This preserves the diagnostic report while keeping the CI decision fail-closed.

To save the gate result for an artifact or downstream job:

\`\`\`bash
agentsl gate ./security-report/agentsl-report.json \
  --policy ./examples/policy/strict.toml \
  --output ./security-report/policy-gate.json
\`\`\`

## Repository self-scan policy

The repository's own `.agentsl-policy.toml` currently requires 65% weighted category coverage. The latest self-scan assessed six of the nine weighted categories (67%); MCP configuration, Agent Skills and persistent memory were not applicable because the repository contains no corresponding target assets. This threshold is intentionally different from the generic strict example's 80%: the report must still be complete, and visible high/critical findings and all suppressions remain blocking. A category marked not assessed is not treated as safe.

## CI integration

A minimal GitHub Actions sequence is:

\`\`\`yaml
- name: Scan agent project
  run: agentsl scan . --format json,sarif --output-dir security-report --allow-incomplete

- name: Enforce security policy
  run: agentsl gate security-report/agentsl-report.json --policy .agentsl-policy.toml --output security-report/policy-gate.json
\`\`\`

Upload \`security-report/\` as an artifact even when the gate fails, so reviewers can inspect the scan and the machine-readable policy decision.

## Exit codes

- \`0\`: the report satisfies the policy.
- \`1\`: one or more policy checks failed.
- \`2\`: the report or policy could not be read or validated.

## Suppressions and visibility

The gate evaluates findings that remain visible in the report. Properly baselined/suppressed findings are excluded from severity, rule-deny and maximum-finding checks, and the result reports the count of suppressed findings. Set `max_suppressed_findings = 0` to reject suppressions, as the repository self-scan does. Suppressions should continue to carry a reason and expiry; a policy file is not a replacement for suppression review.

## Limitations

The gate does not re-run analyzers, change severity, infer exploitability, or calculate a new security score. It evaluates an existing AgentSecurityLab report and the report's declared coverage/completeness. Use the same scan command and configuration across CI jobs when comparing gate results.
