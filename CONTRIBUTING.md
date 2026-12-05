# Contributing

Thanks for helping improve `github.com/Trysac/sk045-k8s-manifest-review`.

## Workflow

1. Branch from `main`; never push to `main` directly.
2. Write a failing test, then the change.
3. `go run ./scripts/check` must pass.
4. Update `CHANGELOG.md` under **Unreleased** and the docs the change affects.
5. Open a pull request describing the problem and the solution.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`,
`test:`, `refactor:`, `chore:`. Releases are git tags `vMAJOR.MINOR.PATCH`.

## Code of conduct

Be respectful and constructive. Maintainers may close contributions that ignore this guide.
