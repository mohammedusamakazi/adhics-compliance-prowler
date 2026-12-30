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
