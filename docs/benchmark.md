# Benchmark methodology

The bundled dataset is a versioned synthetic regression corpus. Its purpose is to keep known rule behavior stable and include benign counterexamples; it is not an independent evaluation set.

## Run

```bash
agentsl benchmark
# Or specify a manifest
agentsl benchmark benchmarks/manifest.json --output benchmark-result.json
```

The installed CLI uses a packaged copy at `agentsl/data/benchmark/manifest.json`. After editing the source corpus, run `python scripts/sync_benchmark.py` to refresh the package copy before building.

## Metrics

For each case, the manifest lists expected rule IDs. The runner compares expected IDs with the set of detected rule IDs and reports true positives, false positives and false negatives across case-rule pairs. It also reports how many registered rules have a positive fixture and lists rules without one. Cases that intentionally test malformed input may declare `expected_incomplete: true` and their exact `expected_analyzer_errors`; this checks that parsing failures are surfaced rather than hidden. An unexpected incomplete result still fails the benchmark.

## Current dataset

The corpus contains **49 synthetic fixtures**. It has at least one positive fixture for **63 of 64 registered rules**. The only rule without a positive manifest fixture is `ASL-DEP-003`, whose OSV integration is exercised separately with a mocked advisory response. This count measures fixture presence, not the breadth of behaviors or real-world detection quality.

- **MCP tool security**: malformed JSON, shell launchers, unpinned package runners, hidden Unicode metadata and instruction-override indicators, duplicate names, cross-inventory name reuse, missing/malformed/valid input schemas, destructive operations, excessive permissions, unencrypted HTTP, embedded credentials, benign restricted configurations.
- **Agent Skills**: remote code execution patterns, incomplete metadata, benign skills.
- **Permissions**: wildcard/unrestricted declarations, sensitive filesystem/shell/network grants, least-privilege examples.
- **Secrets**: literal credential assignments, environment variable references, hard benign placeholders, plus an ephemeral generated fixture for private-key and common provider token formats. The complete token-shaped values are assembled from separate manifest fragments in a temporary directory and are not stored in the repository.
- **Tool execution**: Python eval/exec, OS and subprocess calls, pickle deserialization, JavaScript eval/child-process/VM APIs, safe JSON parsing.
- **Dependencies**: unpinned requirements, pinned versions, floating Node versions, mutable Git sources.
- **Prompt injection**: instruction-override indicators, benign security best-practice prompts.
- **Agent memory**: unguarded persistent memory, memory with controls.
- **Configuration**: Compose privileged mode, host networking, all capabilities, Docker socket and unconfined profiles; Kubernetes privilege escalation, root context, host networking and unconfined seccomp; Docker unpinned images/root user/ADD and hard benign Dockerfiles.
- **Hard benign cases**: documentation mentioning eval, placeholder credentials, pinned Docker, best-practice prompts — designed to test false-positive resistance.

Benign counterparts cover least privilege, environment-variable references, safe parsing, pinned dependencies, benign prompts, memory controls, restricted Kubernetes configuration, and hard benign patterns that resemble findings but are safe.

## Interpretation

A positive-fixture rule-coverage figure describes which rule IDs have at least one authored positive example; it is not the fraction of all possible behaviors tested. The OSV-backed dependency finding is exercised separately with a mocked advisory response rather than a network-dependent fixture. Secret-pattern variants are exercised by both an ephemeral generated benchmark case and unit tests. The generated benchmark case expects all 13 secret-format rules that were previously missing positive manifest fixtures. The generated case assembles synthetic token-shaped values from fragments in a temporary directory; full token strings are not stored in the repository. A perfect score means only that the current scanner matched the expected IDs in these authored fixtures. The corpus is curated and not independently labeled; it does not estimate real-world precision, recall, exploitability, prevalence or overall security posture. It can encode accidental assumptions if fixtures and rule code are developed together.

### Dataset separation

The source corpus lives in `benchmarks/corpus/` and is synced to `agentsl/data/benchmark/` for releases. The same versioned manifest is used both for development regression testing and as the default benchmark dataset. For independent evaluation, maintainers should:

1. Add unseen projects not used during rule development.
2. Label cases blind to scanner output.
3. Record adjudication for disputed findings.
4. Publish dataset versions, rule versions, and execution conditions.
5. Report confidence intervals before making general performance claims.

## Limitations

The bundled corpus is self-authored and only verifies selected rule behavior; it does not validate real-world score quality. Hard benign cases help measure false-positive resistance but do not substitute for independent labeling.
