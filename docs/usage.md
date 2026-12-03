# Usage

```
k8srev scan <path|-> [--format json|md] [--min-severity low|medium|high] [--config FILE]
k8srev fix <path|-> --suggest [--min-severity ...] [--config FILE]
k8srev rules [--format json|md]
k8srev --version | --help
```

`<path>` is a file or a folder (all `.yaml` and `.yml` files below it, hidden names skipped). `-` reads stdin and reports the file as `stdin`.
Multi-document YAML and `kind: List` are supported. Workloads: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, Role, ClusterRole.
The parser reads a strict subset of YAML: block and flow collections, quoted and block scalars. Tabs, duplicate keys, anchors, aliases and tags are errors.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | no findings at or above `--min-severity` |
| 1 | findings (for `fix --suggest`: patches were printed) |
| 2 | usage error, unreadable file, or invalid YAML. The message names the file and the document number: `error: f.yaml: document 2: line 11: ...` |

## Exceptions

`.k8srev.yaml` in the scanned folder (or the file given with `--config`, which replaces it):

```yaml
exceptions:
  - rule: SK045-R01
    workload: Deployment/web   # optional: Kind/name or name; omit for every workload
    reason: sized by the platform team
```

Matching findings are listed under `suppressed` with the reason and do not change the exit code.

## JSON schema

```json
{
  "tool": "k8srev", "version": "1.0.0",
  "files": ["web.yaml"], "min_severity": "low",
  "findings": [{
    "file": "web.yaml", "document": 1, "line": 20, "rule": "SK045-R01", "severity": "medium",
    "workload": "Deployment/web", "namespace": "shop",
    "path": "spec.template.spec.containers[0].resources.requests",
    "message": "...", "fix": "..."
  }],
  "suppressed": [{ "...": "same fields plus", "reason": "..." }],
  "summary": {"findings": 1, "high": 0, "medium": 1, "low": 0, "suppressed": 0}
}
```

Findings are sorted by file, line, rule and path. Output has no timestamps; paths are relative with `/`.
`line` is the line of the deepest field that exists; the missing field itself has no line.

## fix --suggest

Prints strategic-merge patches, one document per workload, and never writes a file. Containers are matched by `name`.
R07 adds a PodDisruptionBudget document. Digests, probe paths and RBAC resource names are placeholders to confirm.

## Examples

```sh
k8srev scan ./rendered --min-severity medium
helm template web ./chart | k8srev scan - --format json
k8srev fix deploy.yaml --suggest > patches.yaml
```

## Related repositories

- u257-k8s-manifest-security covers Pod Security Standards. This tool complements it with probes, PDB and RBAC, and reuses its field-path idea.
- u284-k8s-resource-advisor sizes requests and limits; use it to replace the placeholder values this tool suggests.
