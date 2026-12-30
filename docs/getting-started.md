# Getting started

From nothing to an ADHICS V2 report for your AWS accounts. Each step is one command.

## Prerequisites

| You need | Version | Check with |
|---|---|---|
| Python | 3.10, 3.11, 3.12 or 3.13 (Prowler's supported range) | `python3 --version` |
| Read-only AWS credentials | see [AWS permissions](#aws-permissions) | `aws sts get-caller-identity` |
| AWS CLI (optional, for signing in) | v2 | `aws --version` |

Nothing is installed on AWS and nothing in your accounts is changed: Prowler only reads configuration.

## 1. Create a virtual environment

```bash
python3.12 -m venv .venv && source .venv/bin/activate
```

## 2. Install Prowler and the pack

```bash
pip install "prowler==5.55.0" \
  "adhics-compliance-prowler @ git+https://github.com/mohammedusamakazi/adhics-compliance-prowler@v0.2.1"
```

The pack is a normal Python package. Prowler finds it through a Python entry point, so there is no
fork of Prowler and nothing to copy into Prowler's folders.

## 3. Confirm Prowler sees the framework

```bash
prowler aws --list-compliance | grep adhics
```

Expected: a line with `adhics_2.0`. This step needs no AWS credentials. To see every requirement and the
checks mapped to it:

```bash
prowler aws --list-compliance-requirements adhics_2.0
```

## 4. Get the scan configuration

```bash
curl -fsSLO https://raw.githubusercontent.com/mohammedusamakazi/adhics-compliance-prowler/v0.2.1/examples/prowler-config-uae.yaml
curl -fsSLO https://raw.githubusercontent.com/mohammedusamakazi/adhics-compliance-prowler/v0.2.1/examples/mutelist-outside-uae.yaml
```

Open it and set the periods your own policy defines (unused-credential age, log retention, deadline to
fix vulnerabilities). Keep `organizations_enabled_regions` as `[me-central-1]`: the pack's residency
guardrail fails CS 1.2, CO 9.2 and DP 1.4 if the list is empty or holds any other region. Why this matters
is explained in [the residency check](architecture.md#5-the-residency-check-and-its-guardrail).

## 5. Sign in to AWS

Use whatever you normally use. For example, with IAM Identity Center:

```bash
aws sso login --profile adhics-audit
```

## 6. Run the scan

```bash
prowler aws --profile adhics-audit --compliance adhics_2.0 --config-file prowler-config-uae.yaml \
  --mutelist-file mutelist-outside-uae.yaml
```

- `--compliance adhics_2.0` runs only the checks this framework maps, not all of Prowler's checks.
- `--mutelist-file` mutes region-wide services (GuardDuty, Security Hub, Config, Access Analyzer) outside
  `me-central-1`, where your region policy blocks workloads anyway. Muted rows stay in the CSV. Leave it
  out if you do run workloads in other regions.
- Scan **all regions** (the default). A resource in Ireland or Bahrain is exactly what an ADHICS
  residency review needs to find, so do not limit the scan to `me-central-1`.
- Run it with credentials for the **AWS Organizations management account** (or the account delegated to
  administer Organizations policies) so the region-policy check can read the service control policies.
  Run it again in each member account for the workload checks, or use Prowler's
  [multi-account options](https://docs.prowler.com/).

## 7. Find the results

```text
output/compliance/prowler-output-<account-id>-<timestamp>_adhics_2.0.csv
output/compliance/prowler-output-<account-id>-<timestamp>_adhics_2.0.ocsf.json
```

The terminal also prints a table of PASS and FAIL counts per ADHICS domain. How to read it, filter it for
your category and turn it into audit evidence: [using the report](using-the-report.md).

## AWS permissions

Prowler documents these for a full AWS scan. Attach them to the role or user that runs it:

- AWS managed policy `SecurityAudit`
- AWS managed policy `ViewOnlyAccess`
- Prowler's read-only additions:
  [`prowler-additions-policy.json`](https://github.com/prowler-cloud/prowler/blob/5.55.0/permissions/prowler-additions-policy.json)

All three are read-only.

## Optional: restrict AWS to the UAE region

If your organisation does not yet block other regions, `examples/scp-deny-outside-uae.json` is a starting
point for an AWS Organizations service control policy that denies requests outside `me-central-1`. It is
based on AWS's published example: it exempts global services, and lets the `adhics-audit` and
`break-glass` roles through so the scan itself can still read every region (rename them to your roles).
Attach it to the organization root: that is what the pack's region check looks for. Test it on a non-production organisational unit first: a
region policy applied too widely can lock out workloads and people.

## Upgrade or remove

```bash
pip install --upgrade "adhics-compliance-prowler @ git+https://github.com/mohammedusamakazi/adhics-compliance-prowler@<new-tag>"
pip uninstall adhics-compliance-prowler
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `adhics_2.0` is not listed | The pack is installed in a different Python environment from Prowler | Install both in the same virtual environment; check with `pip show adhics-compliance-prowler` |
| `pip` says *requires a different Python* | Python 3.14 or later | Use Python 3.10 to 3.13, as Prowler does |
| CS 1.2, CO 9.2 or DP 1.4 fail with *Configuration not valid for this requirement* | The scan ran without the UAE config, or with extra regions | Pass `--config-file prowler-config-uae.yaml` with `organizations_enabled_regions: [me-central-1]` |
| `organizations_scp_denies_regions_outside_allowlist` is MANUAL and says policies could not be read | The credentials cannot list service control policies (a member account) | Run that part from the management account or a delegated administrator |
| The same check is MANUAL and names organizational units | The region policy is attached to some OUs or accounts, not the root | Confirm every account that holds health data is under those targets, or attach it to the root |
| The same check FAILs on a policy you believe is right | It allows another region too, uses Allow instead of Deny, limits actions or resources, or is not attached | Read the check's message: it names the extra regions or the gap; compare with `examples/scp-deny-outside-uae.json` |
| Many FAILs for checks such as GuardDuty in unused regions | Prowler checks region-wide services in every enabled region | Pass `--mutelist-file mutelist-outside-uae.yaml` (in `examples/`): it mutes those checks everywhere except `me-central-1`. Muted rows stay in the CSV with `MUTED` set to `True`, so nothing is hidden from an assessor. (The `mute_non_default_regions` setting has no effect on a Prowler 5.55.0 CLI scan.) |
