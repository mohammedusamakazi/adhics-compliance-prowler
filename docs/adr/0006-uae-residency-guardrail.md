# ADR 0006: Force the region setting to exactly the UAE region with two guardrails

Status: accepted; the check it guards was replaced by the pack's strict check in
[ADR 0010](0010-ship-a-strict-region-check.md)

## Context

The check `organizations_scp_check_deny_regions` passes when a region policy covers the regions listed
in the scan setting `organizations_enabled_regions`. Prowler's default for that setting is an empty list,
with which any region-restricting policy passes. ADHICS requires hosting in the UAE (CS 1.2, CO 9.2,
DP 1.4), and AWS's UAE region is `me-central-1` (`me-south-1` is Bahrain).

## Decision

Add two Prowler guardrails to each requirement that uses the check: the setting must be a `subset` of
`[me-central-1]` and a `superset` of `[me-central-1]`. Ship an example config with that value.

## Consequences

- A scan with the default setting, an extra region or the Bahrain region fails these requirements, with
  a reason that names the fix.
- CI proves this with Prowler's own guardrail evaluator.
- If AWS opens another UAE region, the guardrail value and the example change together.
- The guardrail fixes the setting, not the check: the built-in check still passed loose or unattached
  policies. ADR 0010 replaces it with a strict check that the same guardrails now guard.
