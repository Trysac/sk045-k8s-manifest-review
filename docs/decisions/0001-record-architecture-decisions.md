# 1. Record architecture decisions

- Status: accepted
- Date: 2026-12-05

## Context

Decisions about this tool (dependencies, rules, command-line shape) must stay understandable for
future maintainers and for the agents that change the code.

## Decision

We record every significant decision as an Architecture Decision Record in `docs/decisions/`, named
`NNNN-short-title.md`, with the sections Context, Decision and Consequences. A later ADR supersedes
an earlier one explicitly.

## Consequences

- Reviewers can see why the code is the way it is without reading the whole history.
- Adding a dependency or changing the command-line contract requires a new ADR.
