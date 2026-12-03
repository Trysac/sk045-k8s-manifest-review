# Rules

Severity: high means a likely security gap, medium means a reliability or supply-chain gap, low means hardening.

## R01 Requests and limits (medium)
Require `resources.requests.cpu`, `resources.requests.memory` and `resources.limits.memory`.
A missing request makes scheduling a guess; a missing memory limit lets one pod take the whole node.
A CPU limit is a choice: many teams leave it out to avoid throttling, so it is not required.
Patch: add the three fields with sizes from real usage.

## R02 Probes (medium)
Long-running containers need a readinessProbe and a livenessProbe. Skip initContainers, Job and CronJob.
Patch: `httpGet` on a health path, or `tcpSocket` when the process has no HTTP endpoint.

## R03 runAsNonRoot (high)
Set `securityContext.runAsNonRoot: true` on the container, or on the pod. Make sure the image has a numeric user.

## R04 allowPrivilegeEscalation (high)
Set `securityContext.allowPrivilegeEscalation: false` on every container.

## R05 readOnlyRootFilesystem (low)
Set `securityContext.readOnlyRootFilesystem: true` and mount an `emptyDir` where the app writes.

## R06 Image pinning (medium)
Pin with `image: repo/name@sha256:<digest>`. A tag, even a version tag, can move.

## R07 PodDisruptionBudget (medium)
A Deployment with more than one replica needs a PDB in the same namespace whose selector matches the pod labels.
Patch: new document with `minAvailable: 1`.

## R08 RBAC wildcards (high)
In a Role or ClusterRole, `*` in `verbs` or `resources` grants more than needed.
Patch: list the verbs (`get`, `list`, `watch`) and the resources the subject really uses.

## R09 Service account token (low)
Set `automountServiceAccountToken: false` on the pod spec unless the pod calls the Kubernetes API.

## Manual check
`privileged: true`, `hostNetwork: true`, `hostPID: true` or `hostPath` volumes deserve a human decision; explain the risk and ask why.
