# Stack

## Used

| Tool | Why |
|---|---|
| Go >= 1.22 | One toolchain covers build, test and format. |
| gofmt + go vet | The canonical formatter and static checks. |
| gosec + semgrep | Static security analysis in the gate. |
| go test (cover) | Built-in tests and coverage. |
| govulncheck | Reports only vulnerabilities reachable from the code. |
| gitleaks | Secret scanning locally and in CI. |
| GitHub Actions | Thin CI wrapper over the local gate program. |

## Discarded

| Tool | Why not |
|---|---|
| golangci-lint | Large external tool; `go vet`, gosec and semgrep cover this small tool. |
| testify | The standard `testing` package keeps the module dependency-free. |
| Makefile / shell scripts for gates | Not portable to Windows; the gates are a stdlib Go program. |
