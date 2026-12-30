# ADR 0005: Link a check only when its failure means a real ADHICS gap

Status: accepted

## Context

Many Prowler checks are close to an ADHICS requirement but stricter: a 14-character password minimum
where ADHICS asks for 12, a 24-password history where it asks for 3. Linking them would fail organisations
that comply.

## Decision

Link a check only if a PASS evidences part of the control and a FAIL means a gap against ADHICS. Prefer
configurable checks where ADHICS lets the entity choose a value, and document the setting.

## Consequences

- Fewer linked checks, but each failure is worth acting on.
- Some stricter checks that teams may still want are left out; they remain available in Prowler's other
  frameworks.
- The excluded checks and the reasons are listed in the mapping method.
