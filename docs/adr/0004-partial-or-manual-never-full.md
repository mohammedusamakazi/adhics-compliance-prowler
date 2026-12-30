# ADR 0004: Coverage is partial or manual, never full

Status: accepted

## Context

Every ADHICS control asks for more than cloud configuration: an approved policy, a named owner, a review,
a record. A compliance report that says "full" for a control a scan cannot fully evidence misleads its
reader and the assessor.

## Decision

Allow only two coverage values. `partial`: linked checks evidence part of the control, and the rationale
names what stays manual. `manual`: no linked checks, with the reason. The schema rejects any other value.

## Consequences

- The report never overclaims; a PASS is read as "the cloud part is evidenced".
- The report shows more manual work than a tool that overclaims would. That is the point.
