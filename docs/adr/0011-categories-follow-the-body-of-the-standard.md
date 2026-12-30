# ADR 0011: Take each control's category from the body of the standard

Status: accepted (supersedes ADR 0009)

## Context

ADR 0009 followed Appendix 2 (the per-control table) because it seemed the most specific source. A
control-by-control comparison found that the two appendices differ on exactly one control: **AC 2.2**.
Appendix 2 lists it as Basic; the control's own entry in the body of the standard and the totals in
Appendix 1 both say Transitional.

## Decision

Take each control's category from its entry in the body of the standard, which is where an entity reads
its obligations. With AC 2.2 as Transitional the counts are 58 Basic, 40 Transitional and 33 Advanced,
the same as Appendix 1. `framework.yaml` records them and the build fails if the mapping drifts.

## Consequences

- The three sources the standard offers now agree with the pack, except for Appendix 2's one entry.
- Hospitals with 1 to 20 beds see AC 2.2 in their Transitional obligations, as the standard intends.
- If the publisher corrects Appendix 2 or the body, one category and one count change.
