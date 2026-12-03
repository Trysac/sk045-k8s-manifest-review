# Rules

Rule ids are stable. Severity is fixed per rule. Every finding carries the exact field path.

## SK045-R01 Missing resource requests or limits
- Severity: medium
- Detects: a container without `resources.requests.cpu`, `resources.requests.memory` or `resources.limits.memory`. Two findings at most per container: `...resources.requests` and `...resources.limits`.
- Why: the scheduler places pods by requests; a memory limit stops one pod from starving the node.
- Positive: `testdata/rules/r01_pos.yaml`. Negative: `testdata/rules/r01_neg.yaml`.
- Fix: add the missing fields. The patch only adds what is absent, so existing values are kept.

## SK045-R02 Missing readiness or liveness probe
- Severity: medium
- Detects: a container in `containers` without `readinessProbe` or `livenessProbe`. Init containers, Job and CronJob are skipped.
- Why: traffic reaches pods that are not ready; hung containers are never restarted.
- Positive: `r02_pos.yaml`. Negative: `r02_neg.yaml`.
- Fix: add `httpGet` probes (the patch uses the first `containerPort`, else 8080, and placeholder paths).

## SK045-R03 runAsNonRoot is not true
- Severity: high
- Detects: neither the container nor the pod `securityContext` sets `runAsNonRoot: true`.
- Why: a compromised process running as root has more ways out of the container.
- Positive: `r03_pos.yaml`, `r03_r04_pos.yaml`. Negative: `r03_neg.yaml`, `misc/pod-level-sc.yaml` (set on the pod).
- Fix: `securityContext.runAsNonRoot: true`.

## SK045-R04 allowPrivilegeEscalation is not false
- Severity: high
- Detects: the container does not set `allowPrivilegeEscalation: false`.
- Why: setuid binaries can raise privileges above the parent process.
- Positive: `r04_pos.yaml`. Negative: `r04_neg.yaml`.
- Fix: `securityContext.allowPrivilegeEscalation: false`.

## SK045-R05 readOnlyRootFilesystem is not true
- Severity: low
- Detects: the container does not set `readOnlyRootFilesystem: true`.
- Why: an attacker cannot drop tools or change binaries in a read-only filesystem.
- Positive: `r05_pos.yaml`. Negative: `r05_neg.yaml`.
- Fix: `securityContext.readOnlyRootFilesystem: true`, plus `emptyDir` mounts where the app writes.

## SK045-R06 Image uses :latest or has no digest
- Severity: medium
- Detects: any image without `@sha256:`. A version tag alone is also flagged, because a tag can move.
- Why: the running image can change without a manifest change; rollbacks are not reproducible.
- Positive: `r06_pos.yaml` (`:latest`), `r06_pos_tag.yaml` (`:1.4.2`). Negative: `r06_neg.yaml`.
- Fix: `image: repo/name@sha256:<digest>`. The patch writes a placeholder digest of zeros with a comment; replace it.

## SK045-R07 Deployment with more than one replica has no PodDisruptionBudget
- Severity: medium
- Detects: `kind: Deployment` with `spec.replicas` above 1 and no PodDisruptionBudget in the same namespace (and in the scanned files) whose `matchLabels` are a subset of the pod template labels. A PDB with only `matchExpressions` is assumed to match.
- Why: a node drain can evict every replica at once.
- Positive: `r07_pos.yaml`, `r07_pos_otherns.yaml` (PDB in another namespace). Negative: `r07_neg_single.yaml`, `r07_neg_pdb.yaml`.
- Fix: a new PodDisruptionBudget document with `minAvailable: 1`.

## SK045-R08 RBAC rule uses * in verbs or resources
- Severity: high
- Detects: `*` in `verbs` or `resources` of a Role or ClusterRole rule. Path: `rules[N].verbs` or `rules[N].resources`.
- Why: wildcards also grant what is added later.
- Positive: `r08_pos.yaml`. Negative: `r08_neg.yaml`.
- Fix: the patch lists `get`, `list`, `watch` for `*` verbs and a `<resource>` placeholder for `*` resources.

## SK045-R09 automountServiceAccountToken is not disabled
- Severity: low
- Detects: the pod spec does not set `automountServiceAccountToken: false`.
- Why: every pod gets an API token it usually does not use.
- Positive: `r09_pos.yaml`. Negative: `r09_neg.yaml`.
- Fix: `automountServiceAccountToken: false` on the pod spec.

## Exceptions
A finding can be suppressed with `.k8srev.yaml`; it moves to the `suppressed` list with its reason. See `usage.md`.
