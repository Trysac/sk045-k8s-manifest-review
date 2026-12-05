---
name: k8s-manifest-review
description: "Review rendered Kubernetes manifests for resources, probes, securityContext, PDB and RBAC; explain each finding and propose a minimal YAML patch. Works on files only, never on a cluster. Use when reviewing Helm or Kustomize output or raw Kubernetes YAML before deploy."
metadata:
  version: "1.0.0"
---

# Kubernetes manifest review

Review rendered manifests (plain YAML, or the output of a chart or kustomize render saved to a file).
Work on files only. Never connect to a cluster, never run `kubectl apply`.

## When to use

- The user asks to review, harden or "check" a Deployment, StatefulSet, DaemonSet, Job, CronJob or Pod.
- A manifest has no `resources`, no probes, a `:latest` image or a loose `securityContext`.
- A Role or ClusterRole uses `*` for verbs or resources.
- A Deployment runs more than one replica and the repo has no PodDisruptionBudget.

## When NOT to use

- Reviewing a Helm chart's templates and values before rendering: use helm-chart-review.
- Live cluster state or drift: the review reads rendered files only; use kubectl or a cluster scanner.
- Secrets embedded in manifests or values: use iac-secrets-review.
- Rollout strategy and rollback criteria: use deploy-plan-rollback.
- Container image hardening: use dockerfile-hardening.

## Flow

1. Collect the YAML files. If the source is a chart, ask for the rendered output and review that, not the template.
2. Run the lite scanner (see "Scripts"). It covers R01 to R05.
3. Read the manifests for the manual rules R06 to R09 and the privileged check in `references/rules.md`.
4. For each finding give: the field path, why it matters (one sentence), and a minimal YAML patch.
5. Keep patches small: add only the missing fields, never rewrite the whole manifest.
6. Run the scanner again on the patched file and report what is left.

## Scripts

```sh
sh scripts/scan.sh path/to/manifests
```

Takes files or folders. Prints `file:line: SK045-Rnn [severity] message` and exits 1 when it finds something,
0 when clean, 2 on a usage error. It reads block-style YAML line by line; flow-style mappings are recognised
only for resources and securityContext written on one line. Anchors, aliases and templated files are not supported.

## Rules covered

| Rule | Detects | Severity |
| --- | --- | --- |
| R01 | no requests (cpu, memory) or no memory limit | medium |
| R02 | no readinessProbe or livenessProbe (not for Job and CronJob) | medium |
| R03 | `runAsNonRoot` is not true | high |
| R04 | `allowPrivilegeEscalation` is not false | high |
| R05 | `readOnlyRootFilesystem` is not true | low |
| R06 | image uses `:latest` or has no digest (manual) | medium |
| R07 | Deployment with replicas above 1 and no PDB (manual) | medium |
| R08 | RBAC rule with `*` in verbs or resources (manual) | high |
| R09 | `automountServiceAccountToken` not set to false (manual) | low |
| manual | `privileged: true` or `hostNetwork: true` | review |

## Output

One block per workload: findings ordered by severity, each with the path, the reason and the patch.
End with a one-line summary: counts by severity and what was left for the owner to decide.

## Limits

- Static review only: it cannot know the real probe endpoints, resource sizes or which pods a PDB should protect. Patches use placeholders; say so.
- Admission controllers, Pod Security labels and policy engines may enforce more than the manifest shows.
- The full tool with all rules, `fix --suggest` patches and exceptions is the `k8srev` CLI and the pro package.
