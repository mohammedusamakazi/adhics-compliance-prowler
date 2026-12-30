"""Decide whether AWS Organizations service control policies confine an organisation to its allowed regions.

Pure logic with no Prowler or AWS imports, so every rule is unit-tested directly. The Prowler check
`organizations_scp_denies_regions_outside_allowlist` is a thin wrapper around `evaluate`.

Why this exists: Prowler's built-in `organizations_scp_check_deny_regions` passes when a policy lists the
configured regions, even if the policy also allows other regions, only "allows" regions (which restricts
nothing in a service control policy), or is attached to nothing. For a residency requirement such as
ADHICS CS 1.2, the evidence needed is narrower: an attached policy that denies every region except the
allowed ones.

A statement counts as a region restriction when it:
- has Effect "Deny" and Resource "*",
- covers every action: Action "*", or NotAction (a list of exempted, usually global, actions),
- has a StringNotEquals (or StringNotEqualsIgnoreCase) condition on aws:RequestedRegion.

Verdicts:
- PASS:   such a statement denies exactly the allowed regions and its policy is attached to the root.
- MANUAL: it is attached only to some OUs or accounts (whether those cover every workload account
          cannot be seen from the policies alone), or the policies could not be read.
- FAIL:   anything else, with the closest finding explained.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

REGION_KEY = "aws:RequestedRegion"
DENY_OPERATORS = ("StringNotEquals", "StringNotEqualsIgnoreCase")


@dataclass(frozen=True)
class Verdict:
    status: str  # "PASS", "FAIL" or "MANUAL"
    message: str


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _statements(content: Any) -> list[dict]:
    if not isinstance(content, dict):
        return []
    return [s for s in _as_list(content.get("Statement")) if isinstance(s, dict)]


@dataclass(frozen=True)
class _RegionStatement:
    regions: frozenset
    not_action_count: int
    other_conditions: tuple


def _region_statement(statement: dict) -> _RegionStatement | None:
    if statement.get("Effect") != "Deny":
        return None
    if _as_list(statement.get("Resource")) != ["*"]:
        return None
    covers_everything = _as_list(statement.get("Action")) == ["*"] or "NotAction" in statement
    if not covers_everything:
        return None
    condition = statement.get("Condition") or {}
    if not isinstance(condition, dict):
        return None
    regions: set = set()
    found = False
    for operator in DENY_OPERATORS:
        block = condition.get(operator) or {}
        if isinstance(block, dict) and REGION_KEY in block:
            found = True
            regions.update(str(r).lower() for r in _as_list(block[REGION_KEY]))
    if not found:
        return None
    others = tuple(sorted(
        f"{op} {key}"
        for op, block in condition.items() if isinstance(block, dict)
        for key in block
        if not (op in DENY_OPERATORS and key == REGION_KEY)
    ))
    return _RegionStatement(frozenset(regions), len(_as_list(statement.get("NotAction"))), others)


def _review_note(statement: _RegionStatement) -> str:
    notes = []
    if statement.not_action_count:
        notes.append(f"{statement.not_action_count} actions are exempted with NotAction")
    if statement.other_conditions:
        notes.append("other conditions narrow it (" + ", ".join(statement.other_conditions) + ")")
    return (" Review the exemptions: " + "; ".join(notes) + ".") if notes else ""


def evaluate(
    policies: Iterable[Any] | None,
    allowed_regions: Iterable[str] | None,
    *,
    organization_active: bool = True,
) -> Verdict:
    """Return the verdict for the organisation's service control policies.

    `policies` are objects or dicts with `id`, `content` (the policy document) and `targets` (dicts with a
    `Type` of ROOT, ORGANIZATIONAL_UNIT or ACCOUNT), as Prowler's Organizations service provides them.
    `None` means the policies could not be read.
    """
    allowed = frozenset(str(r).lower() for r in (allowed_regions or []))
    if not allowed:
        return Verdict("FAIL", "The scan setting organizations_enabled_regions is empty or missing, so there is no "
                               "allow-list to check. Set it to the allowed regions, for ADHICS [me-central-1].")
    allowed_text = ", ".join(sorted(allowed))
    if not organization_active:
        return Verdict("FAIL", "AWS Organizations is not in use for this account, so no service control policy "
                               "restricts the regions it can use.")
    if policies is None:
        return Verdict("MANUAL", "Service control policies could not be read from this account. Run this check with "
                                 "credentials for the management account or the delegated administrator.")

    partial_attachment = None
    closest = None
    for policy in policies:
        policy_id = _field(policy, "id", "unknown")
        target_types = {str(_field(t, "Type", "")).upper() for t in _as_list(_field(policy, "targets"))}
        for raw in _statements(_field(policy, "content")):
            statement = _region_statement(raw)
            if statement is None:
                continue
            if statement.regions == allowed:
                if "ROOT" in target_types:
                    return Verdict("PASS", f"SCP {policy_id} denies every region except {allowed_text} and is "
                                           f"attached to the organization root.{_review_note(statement)}")
                if target_types:
                    partial_attachment = partial_attachment or Verdict(
                        "MANUAL", f"SCP {policy_id} denies every region except {allowed_text} but is attached only to "
                                  f"{', '.join(sorted(target_types)).lower().replace('_', ' ')} targets, not the root. "
                                  f"Confirm every account that holds health data sits under them.{_review_note(statement)}")
                else:
                    closest = closest or f"SCP {policy_id} denies every region except {allowed_text} but is not attached to anything."
            elif statement.regions > allowed:
                extra = ", ".join(sorted(statement.regions - allowed))
                closest = closest or (f"SCP {policy_id} restricts regions but also allows {extra}, "
                                      f"which is outside the allowed list {allowed_text}.")
            else:
                closest = closest or (f"SCP {policy_id} restricts regions to {', '.join(sorted(statement.regions)) or 'none'}, "
                                      f"which does not match the allowed list {allowed_text}.")
    if partial_attachment:
        return partial_attachment
    return Verdict("FAIL", closest or f"No attached service control policy denies every region except {allowed_text}. "
                                      f"Allow statements do not restrict anything in a service control policy.")
