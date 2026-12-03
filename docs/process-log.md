# Process log

## Time
- Start: 2026-12-03T01:10:56Z
- End: 2026-12-03T01:20:10Z
- Total: about 10 minutes of build time

## Tokens
Builder agent (Sonnet) total for its first assignment: 123,372 tokens and 147 tool calls across 4 repos (sk039, sk045, sk046, sk035), about 30,800 tokens per repo. The orchestrator measured this from the agent usage report; per-repo values are an even split, not separate measurements.

## Errors, causes and fixes
| step | error | cause | fix |
| --- | --- | --- | --- |
| unit tests | TestUnitListAndPod expected the container path first | sorted first finding was R09 on the pod spec | test checks the R04 path |
| unit tests | TestUnitParser wrong line for a block sequence | a sequence node line is its first item | expectation corrected |
| e2e tests | determinism and sorting tests failed with exit 2 | invalid-YAML fixture sat inside a scanned folder | moved to testdata/invalid/multi-invalid.yaml.bad, skipped by the walk |
| docs | write to docs/rules.md failed | docs/ did not exist | mkdir, then write |
| accept 3 | network command flagged in both awk files | the variable name nc matches the netcat pattern | renamed to ncont |
| accept 5 | S003 name does not match folder | pro SKILL.md name had a -pro suffix | name set to k8s-manifest-review |

## Decisions
- R06 flags any image without an @sha256 digest, not only :latest.
- R01 needs requests.cpu, requests.memory and limits.memory.
- The spec says 10 rules but defines R01 to R09; the lite table adds privileged/hostNetwork as a manual item.
- A PDB with only matchExpressions is assumed to match.
- Empty YAML documents are skipped; the document index counts non-empty documents from 1.
- Lite awk is line-based and approximate; the Go CLI is the exact engine.
- Finding line is the line of the deepest existing ancestor field.
- The invalid fixture has a .bad extension so directory scans skip it.
- Pro test cases are cross-checked against both the awk scanner and the Go CLI.

## Verification
- scripts/check.sh green: 12 unit tests, 13 e2e tests, exit codes, determinism, lite scripts.
- Pro scripts run once on the fixtures: scan-pro.sh on testdata/misc/combo.yaml reported R01 to R07 and R09; summarize.sh on testdata/clean printed zero findings.
- Pro tests/run.sh: 30 passed, 0 failed. The same 30 cases give identical rule sets with the Go CLI.
- All 5 before examples report findings; all 5 after examples exit 0.
