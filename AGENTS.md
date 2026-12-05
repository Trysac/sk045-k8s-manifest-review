# AGENTS.md

Instructions for coding agents (and humans) working on `github.com/Trysac/sk045-k8s-manifest-review`.

## Commands

| Task | Command |
|---|---|
| Run every gate (must pass before a PR) | `go run ./scripts/check` |
| Tests only | `go test -cover ./...` |
| Format | `gofmt -w .` |
| Vet | `go vet ./...` |

The gate sequence is: `gofmt -l` (must print nothing), `go vet`, gosec, semgrep, `go test` with
total statement coverage >= 80 %, the documentation manifest (`docs-manifest.json`), gitleaks and
govulncheck. It stops at the first failure.

## Folder map

| Path | Content |
|---|---|
| `*.go` (root) | Package `main`: `fix.go`, `main.go`, `render.go`, `rules.go`, `yaml.go`. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |
| `scripts/check/` | The single definition of the quality gates. |
| `docs/` | Architecture, decisions (ADRs), testing, security, project record, stack, usage, rules. |
| `fabrica.json` | Install and check commands used by the factory and CI. |
| `docs-manifest.json` | Documentation files the docs gate requires. |

## Conventions

- Go >= 1.22, formatted with `gofmt`, clean under `go vet`, gosec and semgrep.
- Standard library only unless an ADR in `docs/decisions/` justifies a dependency.
- If gosec flags a command-line path, move argument parsing out of `main` instead of silencing it (ADR 0002).
- Write the failing test first; rule changes need a positive and a negative fixture.
- Every behavior change updates `README.md`, `CHANGELOG.md` (Unreleased) and, if it is a design
  choice, a new ADR.
- Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`).

## Limits

- Never push to `main`; work on a branch and open a pull request.
- Do NOT edit `.github/`, `fabrica.json`, `docs-manifest.json`, `scripts/` or `go.mod`.
  They are the quality contract; changes to them are made by a human.
- Never lower the coverage threshold or skip a test to make a gate pass.
- Never commit secrets, tokens or `.env` files; gitleaks blocks them.
