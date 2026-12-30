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
from prowler.lib.check.compliance_config_eval import evaluate_config_constraints
from prowler.lib.check.compliance_models import (
    get_bulk_compliance_frameworks_universal,
    load_compliance_framework_universal,
)

REPO = Path(__file__).resolve().parent.parent
FRAMEWORK = "adhics_2.0"
UAE = ["me-central-1"]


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

    guarded = [r for r in framework.requirements if r.config_requirements]
    check({r.id for r in guarded} == {"CO 9.2", "DP 1.4", "CS 1.2"}, "guardrails sit on CO 9.2, DP 1.4 and CS 1.2")
    cases = [([], False), (UAE, True), (UAE + ["eu-west-1"], False), (["me-south-1"], False)]
    for requirement in guarded:
        for regions, expected in cases:
            ok, _ = evaluate_config_constraints(requirement.config_requirements, {"organizations_enabled_regions": regions}, "aws")
            check(ok is expected, f"{requirement.id}: regions {regions or '[] (default)'} -> {'allowed' if expected else 'forced FAIL'}")

    config = load_and_validate_config_file("aws", args.config)
    check(config.get("organizations_enabled_regions") == UAE, "Prowler's config loader keeps the UAE region list")
    for key in ("max_unused_access_keys_days", "max_console_access_days", "log_group_retention_days",
                "inspector2_active_finding_max_age_days"):
        check(key in config, f"Prowler's config loader keeps {key}")


if __name__ == "__main__":
    main()
