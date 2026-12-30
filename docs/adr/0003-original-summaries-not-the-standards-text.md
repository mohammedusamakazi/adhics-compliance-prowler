# ADR 0003: Use control IDs and titles, with summaries in our own words

Status: accepted

## Context

ADHICS is published by the Department of Health, Abu Dhabi. The document carries no licence that allows
reuse of its text, and this project is released under Apache-2.0, as any upstream contribution to
Prowler would be.

## Decision

Take only identifiers and short titles, categories and cross-references from the standard. Write each
control's summary in our own words, in one sentence of at most 35 words (the build enforces the limit).
Do not commit the standard itself.

## Consequences

- The repository can be licensed openly.
- Users still need the standard's full text for an assessment; every page links to the publisher.
- During authoring, a script compared summaries and rationales with the standard; no run of more than
  five consecutive words is shared.
