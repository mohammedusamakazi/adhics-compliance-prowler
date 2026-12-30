"""Prowler check: an attached SCP denies every AWS Region outside the configured allow-list.

Shipped by adhics-compliance-prowler and registered through the `prowler.checks.aws` entry point.
The decision rules live in `adhics_compliance_prowler.region_policy`, which is unit-tested on its own.
It reads the same scan setting as Prowler's built-in region check, `organizations_enabled_regions`.
"""

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.organizations.organizations_client import (
    organizations_client,
)

from adhics_compliance_prowler.region_policy import evaluate


class organizations_scp_denies_regions_outside_allowlist(Check):
    def execute(self):
        findings = []
        organization = organizations_client.organization
        if not organization:
            return findings
        report = Check_Report_AWS(metadata=self.metadata(), resource=organization)
        report.region = organizations_client.region
        policies = organization.policies
        verdict = evaluate(
            None if policies is None else policies.get("SERVICE_CONTROL_POLICY", []),
            organizations_client.audit_config.get("organizations_enabled_regions", []),
            organization_active=organization.status == "ACTIVE",
        )
        report.status = verdict.status
        report.status_extended = verdict.message
        findings.append(report)
        return findings
