# Detection rule authoring and review standard

A new rule is a security claim. It must be testable, explainable and bounded by an explicit analysis scope. Increasing the number of rule IDs is not, by itself, a quality improvement.

## 1. Register the rule

Add the rule to \`agentsl/rules.py\` with:

- A new, stable ID. Never reuse an ID for a different behavior.
- A title that describes the observed condition, not an unproven exploit.
- A severity proportionate to the condition and a clear mapping/reference.
- A category whose coverage semantics match the files actually analyzed.

If a rule's meaning changes materially, document the change and consider a new ID rather than silently changing the meaning of historical findings.

## 2. State the detection contract

Before implementation, document:

- Which file formats, syntax constructs and frameworks are supported.
- What exact evidence triggers a finding.
- Which nearby benign patterns must not trigger it.
- Whether the result is an inventory item, a review signal or a high-confidence finding.
- Known false-positive and false-negative boundaries.
- Whether parsing, imports, aliases, Unicode normalization, comments, strings, nesting and source locations affect the result.

Do not claim taint analysis, runtime reachability, exploitability or effective permissions unless those properties are actually established.

## 3. Implement safe, evidence-linked findings

- Read target content through \`ProjectContext\`; never execute or import target code.
- Keep file discovery, parser and recursion budgets bounded.
- Do not make network requests in default local scans.
- Use AST or structured parsers when available; avoid source-wide substring matching when scope matters.
- Report parser/read failures through analyzer diagnostics so incomplete coverage is visible.
- Keep evidence concise and reproducible. Never include full credentials, private keys or secret values.
- Ensure fingerprints are stable across harmless line movement and do not contain secret material.
- Set confidence according to the evidence actually available.

A malformed file that prevents a relevant analysis must not silently produce a clean result.

## 4. Required tests

For each rule, add the following where relevant:

1. **Positive case:** the supported insecure or suspicious condition is reported.
2. **Benign counterexample:** a nearby safe construct is not reported.
3. **Near-miss case:** small syntax or naming variations do not create an unsupported finding.
4. **Location/evidence:** verify the expected rule ID, file path, line, severity, confidence and redacted evidence.
5. **Scope case:** aliases, nesting, multiple declarations, comments, strings or framework variants do not cross-contaminate unrelated code.
6. **Failure case:** malformed or unsupported input is reported as incomplete when the analyzer cannot safely inspect it.
7. **Cross-platform case:** filesystem and path behavior remains correct on Windows, macOS and Linux when relevant.

Do not test only that a rule ID appears somewhere in a project. A finding pointing to the wrong file or an unrelated line is not a correct detection.

## 5. Benchmark fixtures

When a rule is suitable for the offline corpus:

- Add a small synthetic positive case and at least one benign or near-miss case.
- Add the expected rule IDs to both \`benchmarks/manifest.json\` and \`agentsl/data/benchmark/manifest.json\`.
- Keep those manifests identical.
- Add the fixture under both \`benchmarks/corpus\` and the packaged \`agentsl/data/benchmark/corpus\` where static files are used.
- Never commit live credentials, private keys, personal data or private customer material.
- Use the bounded \`generated_files\` manifest feature for token-shaped test values that should be assembled only in a temporary directory.
- Keep any deliberately incomplete parser case explicit with \`expected_incomplete\` and its expected analyzer-error list.

The benchmark reports fixture agreement, not independent accuracy. A rule with a positive fixture is not thereby validated against all real-world variants.

## 6. External-data and runtime rules

A rule that depends on OSV or another external service must use mocked responses for deterministic unit/integration tests. Network-dependent tests must be opt-in and must not run as an invisible side effect of a default scan.

A runtime rule must define an explicit opt-in boundary, data handling, authorization, network behavior, audit logging and failure mode. Do not silently add remote MCP connections, target execution or proxy behavior to the local static scanner.

## 7. Review gate

A rule change is ready for review only when:

- The detection contract and limitations are documented.
- Positive, benign and near-miss tests pass.
- Analyzer errors and incomplete coverage are correct.
- Secret redaction and fingerprint behavior are tested.
- Benchmark manifests and packaged data are synchronized, where applicable.
- Ruff, the full platform matrix, CodeQL, package build/smoke test, dependency audit and repository policy gate pass on the same commit.
