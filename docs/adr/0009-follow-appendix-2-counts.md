# ADR 0009: Follow the per-control table (Appendix 2) where the standard's totals disagree

Status: superseded by [ADR 0011](0011-categories-follow-the-body-of-the-standard.md), which found the
one control behind the difference

## Context

The standard's Appendix 1 states 58 Basic, 40 Transitional and 33 Advanced controls. Its per-control
table, Appendix 2, adds up to 59, 39 and 33.

## Decision

Use the category given for each control in Appendix 2, record those counts in `framework.yaml`, and have
the build fail if the mapping drifts from them. Document the difference.

## Consequences

- Each control's category comes from the most specific source.
- If the publisher corrects either appendix, one file and one count change.
