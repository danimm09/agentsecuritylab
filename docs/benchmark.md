# Benchmark methodology

The bundled dataset is a small, self-authored synthetic regression corpus. Its purpose is to keep known rule behavior stable and include benign counterexamples; it is not an independent evaluation set.

## Run

```bash
agentsl benchmark
# Or specify a manifest
agentsl benchmark benchmarks/manifest.json --output benchmark-result.json
```

The installed CLI uses a packaged copy at `agentsl/data/benchmark/manifest.json`. After editing the source corpus, run `python scripts/sync_benchmark.py` to refresh the package copy before building.

## Metrics

For each case, the manifest lists expected rule IDs. The runner compares expected IDs with the set of detected rule IDs and reports true positives, false positives and false negatives. Aggregate micro-precision, recall and F1 are computed across case-rule pairs. Per-rule counts and case-level details are included.

## Current dataset

The current corpus contains 22 synthetic fixtures covering MCP tool description/schema risks, duplicate tools, malformed and valid MCP input-schema shapes, skill supply-chain indicators, broad permissions, secret patterns, dynamic execution indicators, dependency pinning, prompt-injection indicators, memory configuration and selected Kubernetes controls. Benign counterparts cover least privilege, environment-variable references, safe parsing, pinned dependencies, benign prompts, memory controls and restricted Kubernetes configuration.

## Interpretation

A perfect score means only that the current scanner matched the expected IDs in these authored fixtures. The corpus is small, curated and not independently labeled; it does not estimate real-world precision, recall, exploitability, prevalence or overall security posture. It can encode accidental assumptions if fixtures and rule code are developed together. Independent maintainers should add unseen projects, label them blind to scanner output, record adjudication, publish dataset versions, and report confidence intervals before making general performance claims.
