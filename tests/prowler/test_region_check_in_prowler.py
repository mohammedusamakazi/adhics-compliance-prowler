"""Runs the pack's region check inside real Prowler against a simulated AWS organisation (moto).

This is the same approach Prowler uses to test its own checks. It needs Prowler and moto installed and
PROWLER_SRC pointing at the matching Prowler source checkout (for Prowler's test helper). CI provides all
three; anywhere else the module is skipped.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

pytest.importorskip("prowler")
pytest.importorskip("moto")
if not os.environ.get("PROWLER_SRC"):
    pytest.skip("PROWLER_SRC is not set", allow_module_level=True)

from boto3 import client  # noqa: E402
from moto import mock_aws  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "prowler_aws_test_utils", Path(os.environ["PROWLER_SRC"]) / "tests" / "providers" / "aws" / "utils.py"
)
utils = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = utils
_spec.loader.exec_module(utils)

from prowler.providers.aws.services.organizations.organizations_service import Organizations  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
REGION = utils.AWS_REGION_EU_WEST_1
UAE = ["me-central-1"]
CHECK = "organizations_scp_denies_regions_outside_allowlist"
PACK_MODULE = f"adhics_compliance_prowler.checks.services.organizations.{CHECK}.{CHECK}"
BUILTIN = "organizations_scp_check_deny_regions"
BUILTIN_MODULE = f"prowler.providers.aws.services.organizations.{BUILTIN}.{BUILTIN}"


def deny_outside(regions):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Action": "*", "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:RequestedRegion": regions}}}]})


def organization_with(content: str | None, attach_to_root: bool):
    """Create the organisation (through Prowler's helper, as its own tests do), then the policy."""
    provider = utils.set_mocked_aws_provider([REGION])
    policy_id = None
    if content is not None:
        org = client("organizations", region_name=REGION)
        policy_id = org.create_policy(Content=content, Description="test", Name="region",
                                      Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]["Id"]
        if attach_to_root:
            org.attach_policy(PolicyId=policy_id, TargetId=org.list_roots()["Roots"][0]["Id"])
    return provider, policy_id


def run(provider, module: str, check_name: str, audit_config: dict) -> list:
    provider._audit_config = audit_config
    with mock.patch("prowler.providers.common.provider.Provider.get_global_provider", return_value=provider):
        with mock.patch(f"{module}.organizations_client", new=Organizations(provider)):
            check_class = getattr(__import__(module, fromlist=[check_name]), check_name)
            return check_class().execute()


@mock_aws
def test_attached_policy_denying_all_but_the_uae_passes():
    provider, policy_id = organization_with(deny_outside(UAE), attach_to_root=True)
    result = run(provider, PACK_MODULE, CHECK, {"organizations_enabled_regions": UAE})
    assert len(result) == 1
    assert result[0].status == "PASS"
    assert policy_id in result[0].status_extended


@mock_aws
def test_repository_example_policy_passes_when_attached():
    example = (REPO / "examples" / "scp-deny-outside-uae.json").read_text(encoding="utf-8")
    provider, _ = organization_with(example, attach_to_root=True)
    result = run(provider, PACK_MODULE, CHECK, {"organizations_enabled_regions": UAE})
    assert result[0].status == "PASS"


@mock_aws
def test_unattached_policy_fails_where_the_built_in_check_passes():
    provider, _ = organization_with(deny_outside(UAE), attach_to_root=False)
    config = {"organizations_enabled_regions": UAE}
    assert run(provider, BUILTIN_MODULE, BUILTIN, config)[0].status == "PASS"
    result = run(provider, PACK_MODULE, CHECK, config)
    assert result[0].status == "FAIL"
    assert "not attached" in result[0].status_extended


@mock_aws
def test_policy_that_also_allows_ireland_fails_where_the_built_in_check_passes():
    provider, _ = organization_with(deny_outside(["me-central-1", "eu-west-1"]), attach_to_root=True)
    config = {"organizations_enabled_regions": UAE}
    assert run(provider, BUILTIN_MODULE, BUILTIN, config)[0].status == "PASS"
    result = run(provider, PACK_MODULE, CHECK, config)
    assert result[0].status == "FAIL"
    assert "eu-west-1" in result[0].status_extended


@mock_aws
def test_missing_region_setting_fails():
    provider, _ = organization_with(deny_outside(UAE), attach_to_root=True)
    result = run(provider, PACK_MODULE, CHECK, {})
    assert result[0].status == "FAIL"
    assert "organizations_enabled_regions" in result[0].status_extended


@mock_aws
def test_no_region_policy_fails():
    provider, _ = organization_with(None, attach_to_root=False)
    result = run(provider, PACK_MODULE, CHECK, {"organizations_enabled_regions": UAE})
    assert result[0].status == "FAIL"

