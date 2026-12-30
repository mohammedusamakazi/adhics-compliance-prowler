# ADR 0001: Ship ADHICS as a Prowler universal framework, installed as a plug-in

Status: accepted

## Context

Prowler has no ADHICS framework. New frameworks can reach users in three ways: copied into Prowler's
`compliance/` folder, merged upstream, or installed as a separate package that Prowler discovers. Prowler
5.55.0 supports the last through the `prowler.compliance.universal` entry point, and its maintainers ask
new frameworks to use the universal JSON format.

## Decision

Write the framework in the universal format and ship it as a Python package that registers the entry
point. Keep the format identical to Prowler's built-in frameworks, so the same file can be proposed
upstream later without changes.

## Consequences

- Users install it with one `pip install`; upgrades of Prowler do not remove it.
- Users get it without waiting for an upstream review.
- The pack must track Prowler's format and check names: CI pins a release and a weekly job watches
  Prowler's latest code (ADR 0008).
