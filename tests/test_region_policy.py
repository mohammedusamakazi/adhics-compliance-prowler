"""Unit tests for the strict region-policy logic behind organizations_scp_denies_regions_outside_allowlist."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from adhics_compliance_prowler.region_policy import evaluate  # noqa: E402

UAE = ["me-central-1"]
ROOT = [{"TargetId": "r-ab12", "Type": "ROOT"}]
OU = [{"TargetId": "ou-ab12-health", "Type": "ORGANIZATIONAL_UNIT"}]


def deny(regions, action="*", not_action=None, resource="*", operator="StringNotEquals", extra=None):
    statement = {"Effect": "Deny", "Resource": resource, "Condition": {operator: {"aws:RequestedRegion": regions}}}
    if not_action is not None:
        statement["NotAction"] = not_action
    else:
        statement["Action"] = action
    if extra:
        statement["Condition"].update(extra)
    return statement


def policy(statements, targets=ROOT, policy_id="p-region"):
    return {"id": policy_id, "content": {"Version": "2012-10-17", "Statement": statements}, "targets": targets}


def test_exact_deny_attached_to_root_passes():
    verdict = evaluate([policy([deny(UAE)])], UAE)
    assert verdict.status == "PASS"
    assert "attached to the organization root" in verdict.message


def test_repository_example_policy_passes_and_flags_its_exemptions():
    example = json.loads((REPO / "examples" / "scp-deny-outside-uae.json").read_text(encoding="utf-8"))
    verdict = evaluate([{"id": "p-example", "content": example, "targets": ROOT}], UAE)
    assert verdict.status == "PASS"
    assert "exempted with NotAction" in verdict.message
    assert "ArnNotLike aws:PrincipalARN" in verdict.message


def test_missing_allow_list_fails_instead_of_passing_everything():
    for setting in ([], None):
        verdict = evaluate([policy([deny(UAE)])], setting)
        assert verdict.status == "FAIL"
        assert "organizations_enabled_regions" in verdict.message


def test_policy_that_also_allows_another_region_fails():
    verdict = evaluate([policy([deny(["me-central-1", "eu-west-1"])])], UAE)
    assert verdict.status == "FAIL"
    assert "eu-west-1" in verdict.message


def test_allow_statement_restricts_nothing_and_fails():
    allow = {"Effect": "Allow", "Action": "*", "Resource": "*",
             "Condition": {"StringEquals": {"aws:RequestedRegion": UAE}}}
    verdict = evaluate([policy([allow])], UAE)
    assert verdict.status == "FAIL"
    assert "Allow statements do not restrict" in verdict.message


def test_unattached_policy_fails():
    verdict = evaluate([policy([deny(UAE)], targets=[])], UAE)
    assert verdict.status == "FAIL"
    assert "not attached" in verdict.message


def test_policy_attached_only_to_an_ou_needs_a_person_to_confirm():
    verdict = evaluate([policy([deny(UAE)], targets=OU)], UAE)
    assert verdict.status == "MANUAL"
    assert "organizational unit" in verdict.message


def test_deny_limited_to_some_actions_does_not_count():
    verdict = evaluate([policy([deny(UAE, action=["ec2:*"])])], UAE)
    assert verdict.status == "FAIL"


def test_deny_limited_to_some_resources_does_not_count():
    verdict = evaluate([policy([deny(UAE, resource="arn:aws:s3:::health-*")])], UAE)
    assert verdict.status == "FAIL"


def test_single_statement_object_and_string_region_are_understood():
    content = {"Version": "2012-10-17", "Statement": deny("ME-CENTRAL-1", operator="StringNotEqualsIgnoreCase")}
    verdict = evaluate([{"id": "p-1", "content": content, "targets": ROOT}], UAE)
    assert verdict.status == "PASS"


def test_a_strict_policy_wins_over_a_loose_one():
    loose = policy([deny(["me-central-1", "eu-west-1"])], policy_id="p-loose")
    strict = policy([deny(UAE)], policy_id="p-strict")
    verdict = evaluate([loose, strict], UAE)
    assert verdict.status == "PASS" and "p-strict" in verdict.message


def test_unreadable_policies_are_manual_not_pass():
    verdict = evaluate(None, UAE)
    assert verdict.status == "MANUAL"
    assert "management account" in verdict.message


def test_organizations_not_in_use_fails():
    assert evaluate([], UAE, organization_active=False).status == "FAIL"


def test_only_the_default_full_access_policy_fails():
    full_access = {"id": "p-FullAWSAccess", "targets": ROOT,
                   "content": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}
    assert evaluate([full_access], UAE).status == "FAIL"


def test_objects_with_attributes_work_like_dicts():
    class Policy:  # the shape of Prowler's Organizations Policy model
        id = "p-obj"
        content = {"Version": "2012-10-17", "Statement": [deny(UAE)]}
        targets = ROOT

    assert evaluate([Policy()], UAE).status == "PASS"
