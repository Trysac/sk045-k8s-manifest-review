# Security and threat model

## Threat model

`k8s-manifest-review` reads files that may come from untrusted repositories or pipelines.

## Guarantees

1. Input files are parsed as text; their content is never executed.
2. No network access: the module imports no network or process-execution packages.
3. gosec checks every path taken from the command line; `#nosec` is not accepted by the gate (ADR 0002).
4. gosec, semgrep, gitleaks and govulncheck run in the gate on every change.
