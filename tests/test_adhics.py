"""Tests on the real ADHICS V2 pack: valid mapping, fresh generated files, residency guardrails."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
PACK = REPO / "frameworks" / "adhics_2.0"
REGION_CHECK = "organizations_scp_denies_regions_outside_allowlist"  # the pack's strict check
UAE_REGIONS = ["me-central-1"]

# Registered in sys.modules before running it: dataclasses look the module up there (Python <= 3.12).
spec = importlib.util.spec_from_file_location("adhics_build_script", REPO / "scripts" / "build.py")
build = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = build
spec.loader.exec_module(build)

framework = yaml.safe_load((PACK / "framework.yaml").read_text(encoding="utf-8"))
controls = yaml.safe_load((PACK / "controls.yaml").read_text(encoding="utf-8"))
generated = json.loads((REPO / framework["outputs"]["json"]).read_text(encoding="utf-8"))


def test_mapping_is_valid():
    builtin, plugin = build.known_checks(framework)
    assert build.validate(framework, controls, builtin, plugin).errors == []


def test_generated_json_is_current():
    assert (REPO / framework["outputs"]["json"]).read_text(encoding="utf-8") == build.render_json(build.to_prowler(framework, controls))


def test_generated_report_is_current():
    _, plugin = build.known_checks(framework)
    report = build.coverage_report(framework, controls, plugin)
    assert (REPO / framework["outputs"]["coverage_report"]).read_text(encoding="utf-8") == report


def test_every_region_check_has_both_uae_guardrails():
    """subset + superset of the UAE list = exactly the UAE list, and an empty list fails the superset."""
    users = [r for r in generated["requirements"] if REGION_CHECK in r["checks"]["aws"]]
    assert users, "the region check should be mapped somewhere"
    for requirement in users:
        guards = {(g["ConfigKey"], g["Operator"]): g for g in requirement.get("config_requirements", [])}
        for operator in ("subset", "superset"):
            guard = guards.get(("organizations_enabled_regions", operator))
            assert guard, f"{requirement['id']} lacks the {operator} guardrail"
            assert guard["Value"] == UAE_REGIONS and guard["Provider"] == "aws" and guard["Check"] == REGION_CHECK


def test_cloud_control_is_mapped_with_residency_and_keys():
    cs12 = next(r for r in generated["requirements"] if r["id"] == "CS 1.2")
    assert cs12["attributes"]["Coverage"] == "Partial"
    assert {REGION_CHECK, "ec2_ebs_volume_encryption", "dynamodb_tables_kms_cmk_encryption_enabled"} <= set(cs12["checks"]["aws"])


def test_weak_built_in_region_check_is_not_mapped():
    """Prowler's built-in check passes unattached or over-permissive policies; the pack's strict check replaces it."""
    mapped = {c for r in generated["requirements"] for c in r["checks"]["aws"]}
    assert "organizations_scp_check_deny_regions" not in mapped


def test_ids_follow_the_standard_order():
    order = list(framework["domains"])
    codes = [c["id"].split()[0] for c in controls]
    assert codes == sorted(codes, key=order.index), "controls must stay grouped by domain in the standard's order"


def test_no_requirement_claims_full_coverage():
    assert {r["attributes"]["Coverage"] for r in generated["requirements"]} == {"Partial", "Manual"}


def test_example_config_matches_the_guardrail():
    config = yaml.safe_load((REPO / "examples" / "prowler-config-uae.yaml").read_text(encoding="utf-8"))
    assert config["aws"]["organizations_enabled_regions"] == UAE_REGIONS


def test_example_policy_denies_every_region_but_the_uae():
    """The shape organizations_scp_check_deny_regions accepts: Deny + StringNotEquals aws:RequestedRegion."""
    policy = json.loads((REPO / "examples" / "scp-deny-outside-uae.json").read_text(encoding="utf-8"))
    deny = [s for s in policy["Statement"] if s["Effect"] == "Deny"]
    assert deny
    regions = deny[0]["Condition"]["StringNotEquals"]["aws:RequestedRegion"]
    assert sorted(regions) == UAE_REGIONS


def test_example_policy_lets_the_audit_role_scan_every_region():
    """Without this exemption the scan itself is denied outside the UAE and misses data stored there."""
    policy = json.loads((REPO / "examples" / "scp-deny-outside-uae.json").read_text(encoding="utf-8"))
    exempt = policy["Statement"][0]["Condition"]["ArnNotLike"]["aws:PrincipalARN"]
    assert any(arn.endswith(":role/adhics-audit") for arn in exempt)
