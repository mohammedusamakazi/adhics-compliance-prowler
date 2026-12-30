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


# --- the docs must describe the pack that is actually built ------------------------------------------------

import re  # noqa: E402

DOCS = [REPO / "README.md", *sorted((REPO / "docs").glob("*.md"))]


def _project_version() -> str:
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    return re.search(r'^version = "([^"]+)"', text, re.MULTILINE).group(1)


def test_install_instructions_point_at_this_version():
    pinned = {m for doc in DOCS for m in re.findall(r"adhics-compliance-prowler[@/]v(\d+\.\d+\.\d+)", doc.read_text(encoding="utf-8"))}
    assert pinned == {_project_version()}


def test_numbers_in_the_docs_match_the_generated_pack():
    requirements = generated["requirements"]
    partial = sum(1 for r in requirements if r["checks"]["aws"])
    manual = len(requirements) - partial
    checks = len({c for r in requirements for c in r["checks"]["aws"]})
    tiers = {t: sum(1 for r in requirements if r["attributes"]["Category"] == t) for t in ("Basic", "Transitional", "Advanced")}
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert f"{partial} controls are linked to {checks} Prowler checks" in readme
    assert f"The other {manual} are marked manual" in " ".join(readme.split())
    method = (REPO / "docs" / "mapping-method.md").read_text(encoding="utf-8")
    assert f"| {partial} |" in method and f"| {manual} |" in method
    assert f"**{tiers['Basic']} Basic, {tiers['Transitional']} Transitional, {tiers['Advanced']} Advanced**" in method
    report = (REPO / "docs" / "using-the-report.md").read_text(encoding="utf-8")
    assert f"| Basic | {tiers['Basic']} |" in report
    assert f"| Basic + Transitional | {tiers['Basic'] + tiers['Transitional']} |" in report
    assert f"{manual} of the {len(requirements)} controls stay manual" in report
    production = (REPO / "docs" / "production.md").read_text(encoding="utf-8")
    assert f"## Cover the manual {round(100 * manual / len(requirements))}%" in production


def test_example_mutelist_mutes_only_region_wide_services_outside_the_uae():
    checks = yaml.safe_load((REPO / "examples" / "mutelist-outside-uae.yaml").read_text(encoding="utf-8"))
    checks = checks["Mutelist"]["Accounts"]["*"]["Checks"]
    builtin = {line.strip() for line in (REPO / framework["prowler_checks_snapshot"]).read_text(encoding="utf-8").splitlines()
               if line.strip() and not line.startswith("#")}
    assert set(checks) <= builtin
    for entry in checks.values():
        assert entry["Exceptions"]["Regions"] == ["me-central-1"]
        assert entry["Regions"] == ["*"]
