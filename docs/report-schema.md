# Report schema and compatibility

Current scan reports use schema version `1.2`. The JSON Schema definition is [`schemas/scan-report.schema.json`](../schemas/scan-report.schema.json). The Python reader validates untrusted JSON before rendering, comparison or further processing.

## Top-level fields

| Field | Purpose |
|---|---|
| `schema_version` | Report schema version (`1.2` for current output) |
| `metadata` | Target, timestamps, AgentSecurityLab version and scan mode |
| `summary` | Severity counts, analyzer status summary, assessment state/warnings, risk review signals and discovery warnings |
| `score` | Experimental score, category weights, coverage, assessment state and assessed/unassessed categories. Incomplete scans withhold `value` and retain only `provisional_value`. |
| `discovered_assets` | Asset paths grouped by discovery category |
| `capability_graph` | Static inventory nodes, source links and conservative relationships |
| `components` | Supported dependency inventory used by SBOM and optional OSV lookup |
| `suppressed_findings` | Findings hidden by reasoned, expiring suppressions |
| `analyzer_status` | Each analyzer's status, applicability, inspected files and errors |
| `findings` | Normalized rule findings with evidence, remediation, references and stable fingerprints |

## Reader safety

The reader rejects unsupported schema versions, malformed field types, oversized collections, invalid severity/confidence values, non-finite numeric values, duplicate capability node IDs and graph edges that reference missing nodes. The HTML renderer escapes data for HTML and JavaScript contexts and applies a restrictive Content Security Policy. Report outputs are written atomically.

## Compatibility

The reader currently accepts versions `1.0`, `1.1` and `1.2`. Current output is `1.2`. Older versions may omit fields introduced later; the reader supplies safe defaults. A future incompatible change must use a new schema version and include migration or compatibility tests.

## Consumer guidance

Consumers should validate `schema_version`, ignore unknown optional fields safely, preserve finding fingerprints where possible, and never treat a missing finding category as evidence of safety. Paths and evidence in reports may reveal sensitive repository structure; do not publish reports without review.
