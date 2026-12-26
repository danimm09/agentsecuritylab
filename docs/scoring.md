# Agent Security Score methodology

The score is an engineering prioritization aid, not a probability of compromise, a certification, or a claim that an agent is secure.

## Category weights

| Category | Weight |
|---|---:|
| MCP security | 20 |
| Agent permissions | 13 |
| Secrets exposure | 12 |
| Configuration security | 8 |
| Dependencies | 10 |
| Prompt injection indicators | 12 |
| Tool execution | 12 |
| Agent Skills supply chain | 8 |
| Agent memory | 5 |
| **Total** | **100** |

## Finding penalties

Within an assessed category, the implementation starts at 100 and subtracts a fixed penalty for every finding:

| Severity | Penalty |
|---|---:|
| Critical | 35 |
| High | 18 |
| Medium | 8 |
| Low | 3 |
| Info | 0 |
| Unknown | 2 |

A category score is capped at zero. The overall score is the weighted average of assessed category scores only. Third-party plugin categories may extend the denominator when their declared weight is positive; plugin weights are not calibrated and should be treated as an experimental extension.

## Coverage

A category is assessed only when its analyzer completed and inspected at least one applicable asset. Categories with no applicable assets, or analyzers that failed, are not included in the score. Coverage is the sum of assessed category weights divided by the sum of all configured category weights. Coverage is not line/branch coverage and does not measure detection completeness. Every report also labels the weighted category coverage as `broad` (80–100%), `partial` (50–79.9%), or `limited` (0–49.9%). The numerical score is conditional on the categories actually assessed; the band must be read alongside the score. A score of 100 with partial or limited coverage does not mean an entire project was assessed as safe.

Discovery truncation, filesystem read errors and analyzer errors make the overall assessment incomplete. In that case AgentSecurityLab preserves the calculated value as `provisional_value`, sets the final `value` to `null`, labels the assessment `incomplete`, and lists the reasons. The CLI exits with status 2 by default; `--allow-incomplete` is an explicit opt-in for workflows that intentionally accept partial coverage. A high score with low coverage is not a strong assessment.

## Per-category detail

Each category in the report includes:

- **Status**: `assessed` (relevant assets found and analyzed) or `not_assessed` (no applicable assets discovered).
- **Score**: 0–100 for assessed categories; `null` for not assessed.
- **Finding count**: Number of findings in the category.
- **Remediation hint**: Suggested next steps.

**Not assessed does not mean safe.** It means the scanner found no applicable assets for that category in the target project. A project with no Dockerfile, for example, will have the configuration category marked `not_assessed` — this does not prove container security, it simply means there was nothing to review.

## Limitations and calibration status

Weights and penalties are initial heuristics. They have not been calibrated against incident outcomes or an independently labeled corpus. Multiple findings caused by one underlying issue may affect a category more than once. The bundled corpus is self-authored and only verifies selected rule behavior; it does not validate real-world score quality. The score remains experimental until independent validation is completed.
