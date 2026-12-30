# Architecture decision records

Short records of the decisions that shape this pack. Each says what was decided, why, and what it costs.

| ADR | Decision |
|---|---|
| [0001](0001-prowler-universal-format-as-a-plug-in.md) | Ship ADHICS as a Prowler universal framework, installed as a plug-in |
| [0002](0002-yaml-source-generated-json.md) | YAML is the only hand-edited source; the Prowler JSON and the report are generated |
| [0003](0003-original-summaries-not-the-standards-text.md) | Use control IDs and titles, with summaries in our own words |
| [0004](0004-partial-or-manual-never-full.md) | Coverage is partial or manual, never full |
| [0005](0005-a-failing-check-must-mean-a-real-gap.md) | Link a check only when its failure means a real ADHICS gap |
| [0006](0006-uae-residency-guardrail.md) | Force the region setting to exactly the UAE region with two guardrails |
| [0007](0007-apache-2-licence.md) | Apache-2.0 licence |
| [0008](0008-pin-prowler-and-watch-for-drift.md) | Pin one Prowler release and watch the latest code weekly |
| [0009](0009-follow-appendix-2-counts.md) | Follow the per-control table (Appendix 2) where the standard's totals disagree (superseded by 0011) |
| [0010](0010-ship-a-strict-region-check.md) | Ship a strict region check as a Prowler plug-in check |
| [0011](0011-categories-follow-the-body-of-the-standard.md) | Take each control's category from the body of the standard |
