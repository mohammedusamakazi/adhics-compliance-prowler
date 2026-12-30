"""Verify the pack against a real Prowler installation (run in CI after `pip install prowler==<pin> .`).

Uses Prowler's own functions, not copies of them:
  1. the universal loader parses the generated JSON,
  2. Prowler's plug-in discovery finds the installed pack for AWS (and not for other providers),
  3. Prowler's guardrail evaluator forces a FAIL unless the allowed regions are exactly the UAE,
  4. Prowler's config loader accepts the example config and keeps every key.

Exits non-zero on the first failure.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from prowler.config.config import load_and_validate_config_file
from prowler.config.schema.aws import AWSProviderConfig
from prowler.lib.check.compliance_config_eval import (
    apply_config_status,
    build_requirement_config_status,
    evaluate_config_constraints,
)
from prowler.lib.check.models import CheckMetadata
from prowler.providers.aws.lib.mutelist.mutelist import AWSMutelist
from prowler.lib.check.compliance_models import (
    get_bulk_compliance_frameworks_universal,
    load_compliance_framework_universal,
)

REPO = Path(__file__).resolve().parent.parent
FRAMEWORK = "adhics_2.0"
UAE = ["me-central-1"]
PACK_CHECK = "organizations_scp_denies_regions_outside_allowlist"


def check(condition: bool, message: str) -> None:
    print(("ok    " if condition else "FAIL  ") + message)
    if not condition:
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", default=str(REPO / "src/adhics_compliance_prowler/universal" / f"{FRAMEWORK}.json"))
    parser.add_argument("--config", default=str(REPO / "examples/prowler-config-uae.yaml"))
    args = parser.parse_args()

    framework = load_compliance_framework_universal(args.json)
    check(framework is not None, "Prowler's universal loader parses the JSON")
    check(len(framework.requirements) == 131, f"131 requirements loaded (got {len(framework.requirements)})")

    aws = get_bulk_compliance_frameworks_universal("aws")
    check(FRAMEWORK in aws, "plug-in discovery offers adhics_2.0 for AWS scans")
    check(FRAMEWORK not in get_bulk_compliance_frameworks_universal("azure"), "and not for Azure scans")

    metadata = CheckMetadata.get_bulk("aws")
    check(PACK_CHECK in metadata, "Prowler discovers the pack's region check and validates its metadata")
    mapped = {c for r in framework.requirements for c in r.checks.get("aws", [])}
    check(mapped <= set(metadata), f"every mapped check is known to Prowler ({len(mapped)} checks)")

    guarded = [r for r in framework.requirements if r.config_requirements]
    check({r.id for r in guarded} == {"CO 9.2", "DP 1.4", "CS 1.2"}, "guardrails sit on CO 9.2, DP 1.4 and CS 1.2")
    cases = [([], False), (UAE, True), (UAE + ["eu-west-1"], False), (["me-south-1"], False)]
    for requirement in guarded:
        for regions, expected in cases:
            ok, _ = evaluate_config_constraints(requirement.config_requirements, {"organizations_enabled_regions": regions}, "aws")
            check(ok is expected, f"{requirement.id}: regions {regions or '[] (default)'} -> {'allowed' if expected else 'forced FAIL'}")

    # The verdict covers the whole requirement: every row is forced to FAIL, not only the region check's.
    verdicts = build_requirement_config_status(framework.requirements, {"organizations_enabled_regions": []}, "aws")
    for requirement in guarded:
        status, reason = apply_config_status("PASS", "encryption check passed", verdicts.get(requirement.id))
        check(status == "FAIL" and "me-central-1" in reason,
              f"{requirement.id}: with the default config even a passing row of another check becomes FAIL")

    # Known Prowler behaviour: a guardrail whose setting is absent from a custom config file is skipped.
    # The pack's own strict region check fails on its own in that case (see tests/test_region_policy.py).
    ok, _ = evaluate_config_constraints(guarded[0].config_requirements, {}, "aws")
    check(ok, "documented gap: Prowler skips the guardrail when the setting is missing from a custom config")

    known_keys = set(AWSProviderConfig.model_fields)
    for requirement in guarded:
        for constraint in requirement.config_requirements:
            check(constraint.ConfigKey in known_keys, f"{requirement.id}: guardrail setting {constraint.ConfigKey} exists in Prowler")

    config = load_and_validate_config_file("aws", args.config)
    check(config.get("organizations_enabled_regions") == UAE, "Prowler's config loader keeps the UAE region list")
    for key in ("max_unused_access_keys_days", "max_console_access_days", "log_group_retention_days",
                "inspector2_active_finding_max_age_days"):
        check(key in config, f"Prowler's config loader keeps {key}")

    # The example mutelist: region-wide services muted outside the UAE only, nothing else muted.
    mutelist = AWSMutelist(mutelist_path=str(REPO / "examples" / "mutelist-outside-uae.yaml"))
    def muted(check_id: str, region: str) -> bool:
        return mutelist.is_muted("123456789012", check_id, region, "detector", "")
    check(muted("guardduty_is_enabled", "eu-west-1"), "example mutelist mutes GuardDuty outside the UAE")
    check(not muted("guardduty_is_enabled", "me-central-1"), "and keeps it in me-central-1")
    check(not muted("ec2_ebs_volume_encryption", "eu-west-1"), "and mutes nothing else")


if __name__ == "__main__":
    main()
