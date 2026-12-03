# sk045-k8s-manifest-review

`k8srev` reviews rendered Kubernetes manifests for resources, probes, securityContext, PDB and RBAC.
It explains each finding, gives the exact field path and prints a minimal YAML patch.
It works on files only: no cluster access, no network, no environment reads. Standard library only.

## Install

```sh
go build -o k8srev .
```

Go 1.22 or newer. The binary is a single static file.

## Usage

```sh
k8srev scan ./rendered                       # markdown report
k8srev scan deploy.yaml --format json        # stable JSON
helm template web ./chart | k8srev scan -    # stdin
k8srev scan ./rendered --min-severity high   # only high findings
k8srev fix deploy.yaml --suggest             # patches, never writes
k8srev rules                                 # list the rules
```

## Rules

| Rule | Detects | Severity |
| --- | --- | --- |
| SK045-R01 | no requests or limits | medium |
| SK045-R02 | no readiness or liveness probe | medium |
| SK045-R03 | `runAsNonRoot` missing | high |
| SK045-R04 | `allowPrivilegeEscalation` not false | high |
| SK045-R05 | `readOnlyRootFilesystem` missing | low |
| SK045-R06 | image `:latest` or without digest | medium |
| SK045-R07 | Deployment with replicas above 1 and no PDB | medium |
| SK045-R08 | RBAC with `*` in verbs or resources | high |
| SK045-R09 | service account token not disabled | low |

## Example output

```
- [medium] SK045-R01 line 20 `spec.template.spec.containers[0].resources.requests`: Container app has no resources.requests for cpu and memory.
  Fix: Set resources.requests.cpu, resources.requests.memory and resources.limits.memory.
```

## Exit codes

0 no findings at or above the threshold, 1 findings, 2 usage or input error (the message names the document number).

## More

- `docs/usage.md` CLI, JSON schema, exceptions. `docs/rules.md` every rule with examples.
- `skill/k8s-manifest-review/` is the lite agent skill with an awk scanner for R01 to R05.
- `sh scripts/check.sh` runs build, tests and the skill scripts.
