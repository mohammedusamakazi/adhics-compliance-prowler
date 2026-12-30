# ADR 0002: YAML is the only hand-edited source; the Prowler JSON and the report are generated

Status: accepted

## Context

The Prowler JSON is long, repetitive and unfriendly to review (131 requirements, attribute metadata,
output settings). Reviewers need to see one control at a time, with the reason for each check.

## Decision

Keep one YAML entry per control, validated by a JSON Schema and by `scripts/build.py`. Generate the
JSON and a Markdown coverage report from it. Commit both outputs, and make CI fail if they differ from
what the YAML produces (`make check`).

## Consequences

- Pull requests show a readable diff in YAML and in the coverage report.
- The generated files can never drift from the mapping unnoticed.
- One extra step for contributors: run `make build` after editing.
