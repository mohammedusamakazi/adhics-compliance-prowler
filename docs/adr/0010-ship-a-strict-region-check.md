# ADR 0010: Ship a strict region check as a Prowler plug-in check

Status: accepted (replaces the use of `organizations_scp_check_deny_regions` described in ADR 0006)

## Context

Residency (CS 1.2, CO 9.2, DP 1.4) was evidenced with Prowler's built-in check
`organizations_scp_check_deny_regions`. Reading its code showed it passes in cases that are not residency:

- a policy that denies outside the UAE **and** Ireland, when the scan lists only the UAE;
- a policy that only *allows* the listed regions, which restricts nothing in a service control policy;
- a policy that exists but is attached to nothing.

Under ADR 0005 a check whose PASS does not evidence the control should not be linked. The guardrails of
ADR 0006 fix the scan setting, not these cases.

## Decision

Write a check, `organizations_scp_denies_regions_outside_allowlist`, and ship it in the pack as a Prowler
plug-in check (the `prowler.checks.aws` entry point). It passes only when a service control policy
denies every action on every resource outside **exactly** `organizations_enabled_regions` and is
attached to the organization root. It reports MANUAL when the policy is attached only to some OUs or
accounts, or when the credentials cannot read policies, and FAIL otherwise. It lists `NotAction`
exemptions and other conditions in its message for a person to review. Link it to the three residency
controls instead of the built-in check, and keep ADR 0006's guardrails on it.

The decision rules live in a module with no Prowler dependency (`region_policy.py`) so they are unit
tested on their own; CI also runs the check inside real Prowler against a simulated organisation (moto),
side by side with the built-in check, to show the cases where they differ.

## Consequences

- Residency evidence means what it says. The cost is one check to maintain, kept in step with Prowler's
  Organizations service through the weekly drift job.
- A built-in Prowler check with the same name would silently win, so the build rejects a name collision.
- Offering the check, or an option on the built-in one, to Prowler upstream would let everyone benefit.
  That is a conversation with Prowler's maintainers first.
