# ADR 0008: Pin one Prowler release and watch the latest code weekly

Status: accepted

## Context

Prowler releases often and sometimes renames or removes checks. A mapping that names a missing check is
rejected by Prowler's validator.

## Decision

Pin Prowler (version and tag commit) in CI and keep a snapshot of that release's AWS check IDs, which
the build validates against without installing Prowler. Run Prowler's validator against Prowler's master
branch every week and list the AWS checks added or removed since the pin.

## Consequences

- Builds are reproducible and fast.
- A breaking change upstream shows up as a failed weekly job, before users hit it.
- Moving to a new release is a deliberate, reviewed change (see the mapping method).
- The weekly job installs Prowler master and runs the same steps as CI (validator, loader, guardrails,
  the region check against a simulated organisation, CLI), so it catches runtime changes, not only
  renamed checks.
- GitHub pauses scheduled workflows after 60 days without repository activity. The workflow can be
  re-enabled from the Actions tab, and should be run by hand before raising the pinned release.
