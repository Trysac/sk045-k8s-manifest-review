# Architecture

## Overview

`k8s-manifest-review` (`sk045`) is a zero-dependency Go command-line tool. `k8srev` reviews rendered Kubernetes manifests for resources, probes, securityContext, PDB and RBAC. It explains each finding, gives the exact field path and prints a minimal YAML patch. It works on files only: no cluster access, no network, no environment reads. Standard library only.

## Components

| Path | Role |
|---|---|
| `*.go` (root) | Package `main`: `fix.go`, `main.go`, `render.go`, `rules.go`, `yaml.go`. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |

Rules are identified as `SK045-Rnn`; [rules.md](rules.md) lists them and [usage.md](usage.md) shows
the commands, flags and exit codes.
