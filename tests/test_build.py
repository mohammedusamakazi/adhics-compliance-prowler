"""Unit tests for scripts/build.py: validation rules and the generated Prowler document."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
FIXTURE = REPO / "tests" / "fixtures" / "mini"

# Registered in sys.modules before running it: dataclasses look the module up there (Python <= 3.12).
spec = importlib.util.spec_from_file_location("adhics_build_script", REPO / "scripts" / "build.py")
build = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = build
spec.loader.exec_module(build)


@pytest.fixture
def framework():
    return yaml.safe_load((FIXTURE / "framework.yaml").read_text(encoding="utf-8"))


@pytest.fixture
def controls():
    return yaml.safe_load((FIXTURE / "controls.yaml").read_text(encoding="utf-8"))


@pytest.fixture
def known():
    return build.load_check_ids(FIXTURE / "checks.txt")


def errors(framework, controls, known):
    return build.validate(framework, controls, known).errors


def test_fixture_is_valid(framework, controls, known):
    assert errors(framework, controls, known) == []


def test_snapshot_ignores_comment_lines(known):
    assert "organizations_scp_check_deny_regions" in known
    assert not any(check.startswith("#") for check in known)


def test_schema_rejects_unknown_field(framework, controls, known):
    controls[0]["full_text"] = "copied wording"
    assert any("Additional properties" in e for e in errors(framework, controls, known))


def test_schema_rejects_full_coverage(framework, controls, known):
    controls[2]["coverage"] = "full"
    assert any("coverage" in e for e in errors(framework, controls, known))


def test_duplicate_id(framework, controls, known):
    controls[1]["id"] = "CS 1.2"
    assert any("duplicate control ID" in e for e in errors(framework, controls, known))


def test_manual_control_must_not_list_checks(framework, controls, known):
    controls[0]["checks"]["aws"] = ["kms_cmk_are_used"]
    assert any("manual but checks are listed" in e for e in errors(framework, controls, known))


def test_partial_control_needs_checks(framework, controls, known):
    controls[2]["checks"]["aws"] = []
    controls[2].pop("config_requirements")
    assert any("partial but no checks" in e for e in errors(framework, controls, known))


def test_unknown_check_is_rejected(framework, controls, known):
    controls[2]["checks"]["aws"].append("s3_bucket_made_up_check")
    assert any("neither in the Prowler snapshot nor a pack check" in e for e in errors(framework, controls, known))


def test_guardrail_must_guard_a_listed_check(framework, controls, known):
    controls[2]["config_requirements"][0]["Check"] = "cloudtrail_multi_region_enabled"
    assert any("guardrail check" in e for e in errors(framework, controls, known))


def test_guardrail_list_operator_needs_list(framework, controls, known):
    controls[2]["config_requirements"][0]["Value"] = "me-central-1"
    assert any("needs a list value" in e for e in errors(framework, controls, known))


def test_domain_must_match_id_prefix(framework, controls, known):
    controls[0]["domain"] = "Cloud Security"
    assert any("does not match code HR" in e for e in errors(framework, controls, known))


def test_parent_control_must_match_id(framework, controls, known):
    controls[2]["control"] = "CS 2 Something Else"
    assert any("parent control" in e for e in errors(framework, controls, known))


def test_summary_word_limit(framework, controls, known):
    controls[0]["summary"] = "word " * (build.SUMMARY_MAX_WORDS + 1)
    assert any("summary has" in e for e in errors(framework, controls, known))


def test_counts_are_enforced(framework, controls, known):
    controls.pop(0)
    found = errors(framework, controls, known)
    assert any("expected 3 controls" in e for e in found)
    assert any("Human Resource Security" in e for e in found)


def test_service_provider_count_is_enforced(framework, controls, known):
    controls[0]["service_provider"] = True
    assert any("Service Provider controls" in e for e in errors(framework, controls, known))


def test_prowler_document_shape(framework, controls):
    doc = build.to_prowler(framework, controls)
    assert {"framework", "name", "version", "description", "requirements", "attributes_metadata", "outputs"} <= doc.keys()
    declared = {m["key"] for m in doc["attributes_metadata"]}
    assert doc["outputs"]["table_config"]["group_by"] in declared
    for requirement in doc["requirements"]:
        assert set(requirement["attributes"]) <= declared
        assert "aws" in requirement["checks"], "every requirement needs an aws key so Prowler lists the framework"
        for guard in requirement.get("config_requirements", []):
            assert guard["Provider"] == "aws"


def test_prowler_attribute_values_match_enums(framework, controls):
    doc = build.to_prowler(framework, controls)
    enums = {m["key"]: m["enum"] for m in doc["attributes_metadata"] if "enum" in m}
    for requirement in doc["requirements"]:
        for key, allowed in enums.items():
            assert requirement["attributes"][key] in allowed


def test_manual_control_has_empty_aws_list(framework, controls):
    doc = build.to_prowler(framework, controls)
    manual = next(r for r in doc["requirements"] if r["id"] == "HR 1.1")
    assert manual["checks"] == {"aws": []}
    assert manual["attributes"]["Coverage"] == "Manual"


def test_generation_is_deterministic(framework, controls):
    first = build.render_json(build.to_prowler(framework, copy.deepcopy(controls)))
    second = build.render_json(build.to_prowler(framework, copy.deepcopy(controls)))
    assert first == second
    json.loads(first)


def test_coverage_report_counts(framework, controls):
    report = build.coverage_report(framework, controls)
    assert "| Controls in the standard | 3 |" in report
    assert "| Controls with cloud evidence (partial) | 1 (33%) |" in report
    assert "CS 1.2" in report and "(guardrail)" in report


def test_check_mode_reports_stale_files(tmp_path, monkeypatch, framework):
    monkeypatch.setattr(build, "REPO", tmp_path)
    target = tmp_path / "frameworks" / "mini"
    target.mkdir(parents=True)
    for name in ("framework.yaml", "controls.yaml"):
        (target / name).write_text((FIXTURE / name).read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "tests" / "fixtures" / "mini").mkdir(parents=True)
    (tmp_path / "tests" / "fixtures" / "mini" / "checks.txt").write_text((FIXTURE / "checks.txt").read_text(encoding="utf-8"), encoding="utf-8")

    assert build.build(target, check_only=True) == 1          # nothing generated yet
    assert build.build(target, check_only=False) == 0         # writes the files
    assert build.build(target, check_only=True) == 0          # now up to date


def test_pack_check_may_not_reuse_a_built_in_name(framework, controls, known):
    result = build.validate(framework, controls, known, plugin_checks={"kms_cmk_are_used"})
    assert any("same name as a Prowler built-in" in e for e in result.errors)


def test_pack_checks_are_found_by_layout(tmp_path):
    check = tmp_path / "services" / "organizations" / "organizations_example_check"
    check.mkdir(parents=True)
    (check / "organizations_example_check.py").write_text("", encoding="utf-8")
    assert build.load_plugin_check_ids(tmp_path) == set()  # no metadata file yet
    (check / "organizations_example_check.metadata.json").write_text("{}", encoding="utf-8")
    assert build.load_plugin_check_ids(tmp_path) == {"organizations_example_check"}


def test_table_splits_each_domain_by_compliance_tier(framework, controls):
    table = build.to_prowler(framework, controls)["outputs"]["table_config"]
    values = table["split_by"]["values"]
    assert table["split_by"]["field"] == "Category"
    assert values == ["Basic", "Transitional", "Advanced"]
    # Prowler matches split values by substring, so no tier name may contain another.
    assert not any(a != b and a in b for a in values for b in values)

