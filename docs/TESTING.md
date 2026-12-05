# Testing

- Run `go run ./scripts/check`; it runs `go test` over every package and fails below 80 % total
  statement coverage.
- Test files: `e2e_test.go`, `unit_test.go`.
- Tests use only fixtures under `testdata/` or files written to `t.TempDir()`; there is no network,
  no clock dependency and no live model call, so results are deterministic.
- A new rule needs a fixture that triggers it and one that does not, plus an exit-code assertion.
