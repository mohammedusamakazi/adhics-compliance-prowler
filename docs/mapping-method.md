# Mapping method

How each ADHICS V2 control was mapped to Prowler checks, what the mapping can and cannot show, and how
to change it.

## Source

| | |
|---|---|
| Standard | Abu Dhabi Healthcare Information and Cyber Security Standard (ADHICS), version 2 |
| Publisher | Department of Health, Abu Dhabi |
| Reference | `DOH/SD/ICSO/ADHICS/V2/2024`, published May 2024, effective August 2024, next revision due May 2027 |
| Structure | 11 domains, 131 controls, each in one tier (Basic, Transitional, Advanced), 70 also tagged for Service Providers |
| Where to get it | The Department of Health's [ADHICS page](https://www.doh.gov.ae/en/programs-initiatives/Aamen) |

The standard itself is not stored in this repository.

## What comes from the standard and what does not

| Field | Source |
|---|---|
| Control ID, title, parent control, domain | The standard's Appendix 2 (summary of controls) |
| Category (Basic, Transitional, Advanced) | Each control's entry in the body of the standard (see [below](#categories-where-the-standard-disagrees-with-itself)) |
| Service Provider tag, UAE IA reference | Appendix 2 |
| Summary | **Written for this project.** One sentence, at most 35 words, checked by the build |
| Coverage, checks, guardrails, rationale | **This project's analysis** |

Summaries describe what each control asks for in plain words. They are not quotations, and the
standard's full text is needed for an assessment. A script compared every summary and rationale with the
standard's text during authoring: none shares a run of more than five consecutive words with it.

## The mapping rule

> A Prowler check is linked to a control only if a **PASS** evidences part of what the control asks for,
> **and** a **FAIL** means a real gap against ADHICS.

The second half matters as much as the first. A check that is stricter than ADHICS would fail
organisations that comply, and a compliance report that cries wolf gets ignored. Examples:

| Check | ADHICS asks for | Decision |
|---|---|---|
| `iam_password_policy_lowercase`, `_uppercase`, `_number`, `_symbol` | Passwords with lower case, upper case, digits and special characters (AC 2.3) | **Linked**: exact match |
| `iam_password_policy_minimum_length_14` | At least 12 characters | **Not linked**: a 12-character policy complies but fails the check |
| `iam_password_policy_reuse_24` | History of 3 passwords | **Not linked**: far stricter than ADHICS |
| `iam_password_policy_expires_passwords_within_90_days_or_less` | Change passwords periodically, period not fixed | **Not linked**: ADHICS sets no number |
| `iam_user_accesskey_unused`, `iam_user_console_access_unused` | Disable accounts after an inactivity period the entity defines (AC 2.1) | **Linked**: the period is a Prowler setting, so you set your own |
| `vpc_subnet_separate_private_public` | Keep internal systems off the internet (AC 5.4) | **Not linked**: it fails a VPC with only private subnets, the safest layout |
| `s3_bucket_object_lock`, `s3_bucket_lifecycle_enabled` | Retain the records the entity chooses (CO 5.2) | **Not linked**: they fail every bucket without the feature, not just archives |
| `iam_aws_attached_policy_no_administrative_privileges` | Control privileged access (AC 2.2) | **Not linked**: ADHICS allows administrator accounts for administrative work |
| `sqs_queues_server_side_encryption_enabled` | Encrypt data at rest | **Not linked**: it fails queues encrypted with SQS-managed keys |
| `ec2_ebs_volume_encryption`, `rds_cluster_storage_encrypted` and other at-rest checks | Encrypt data at rest (CS 1.2, SA 3.1) | **Linked**: they fail only on data that is not encrypted |
| `organizations_scp_check_deny_regions` (built in) | Host in the UAE (CS 1.2) | **Replaced** by the pack's own strict check: the built-in one passes policies that also allow other regions, or are not attached ([ADR 0010](adr/0010-ship-a-strict-region-check.md)) |

## Coverage values

| Value | Rule | Count |
|---|---|---:|
| `partial` | At least one linked check; the rationale says what stays manual | 40 |
| `manual` | No linked checks; the rationale says why AWS configuration cannot evidence it | 91 |

There is no `full`. Every ADHICS control asks for something a scan cannot see: an approved policy, a
named owner, a review, a record. See [ADR 0004](adr/0004-partial-or-manual-never-full.md).

Typical manual reasons: policies and documents; HR process; physical and environmental security (the
data-centre side belongs to AWS and is evidenced by AWS's audit reports); contracts and suppliers; medical
devices, endpoints and removable media; application behaviour such as session timeouts and input
validation.

## Entity-defined settings

Where ADHICS leaves a number to the entity, the pack links a configurable Prowler check and the example
config file holds the setting:

| Setting | Controls | Example value |
|---|---|---|
| `max_unused_access_keys_days`, `max_console_access_days` | AC 2.1, HR 4.3 | 45 |
| `log_group_retention_days` | CO 6.2, IM 2.5 | 365 |
| `inspector2_active_finding_max_age_days` | CO 7.1 | 30 |
| `organizations_enabled_regions` | CS 1.2, CO 9.2, DP 1.4 | `[me-central-1]`, enforced by guardrails |

Only the region list is enforced by guardrails, because ADHICS fixes it (the UAE). The others are yours to
set.

## Known limits

1. **Region-policy check.** The pack's `organizations_scp_denies_regions_outside_allowlist` passes only
   when a policy attached to the organization root denies every action outside exactly the regions you
   list. Real policies exempt global services (`NotAction`) and audit roles (a principal condition); the
   check passes them and lists the exemptions in its message, so review those once by hand. It needs
   credentials that can read service control policies, otherwise it reports MANUAL.
2. **Global services.** IAM, CloudFront, Route 53 and similar services have no region; region policies
   exempt them. Their data handling needs separate review.
3. **Key custody (CS 1.2).** ADHICS says the cloud provider must not supply, store or control the
   encryption keys. Customer-managed AWS KMS keys are still held in AWS hardware. Meeting the requirement
   strictly needs imported key material or an external key store, which the linked checks cannot tell
   apart. CS 1.2 is partial for that reason, among others.
4. **Capability, not response.** Checks such as `guardduty_is_enabled` show a capability is on, not that
   anyone acts on its findings.
5. **AWS only.** Operating systems, applications, endpoints, medical devices, on-premises networks and
   other clouds are outside the scan.
6. **Region of resources versus region of data.** Checks find resources by region. Data copied out by an
   application, or support staff abroad, are not visible to a configuration scan (CO 9.2, DP 1.4).

## Categories: where the standard disagrees with itself

The standard's Appendix 1 states 58 Basic, 40 Transitional and 33 Advanced controls; the per-control table
in Appendix 2 adds up to 59, 39 and 33. The whole difference is one control, **AC 2.2**: Appendix 2 lists
it as Basic, while its own entry in the body of the standard says Transitional. The pack takes categories
from the body, so it matches Appendix 1: **58 Basic, 40 Transitional, 33 Advanced**. `framework.yaml`
records these counts and the build fails if the mapping drifts from them
([ADR 0011](adr/0011-categories-follow-the-body-of-the-standard.md)).

A few control IDs are misprinted in Appendix 2 (for example "CM 11" for CO 11). The pack uses the IDs from
the body of the standard.

## Changing the mapping

1. Edit `frameworks/adhics_2.0/controls.yaml`. Keep one sentence per summary, in your own words, and
   give a reason for every check you add or remove.
2. Run `make build`. It validates everything and regenerates the Prowler JSON and the coverage report.
3. Run `make test`.
4. Open a pull request. The diff of `docs/coverage/adhics_2.0.md` shows reviewers exactly what changed
   in plain language.

## Moving to a new Prowler release

1. Regenerate the snapshot from the new release's source:
   `python scripts/snapshot_checks.py <prowler-checkout> <version> --output data/prowler-aws-checks-<version>.txt`
2. Point `prowler_checks_snapshot` in `framework.yaml` at it, and update `PROWLER_VERSION` and
   `PROWLER_COMMIT` in `.github/workflows/ci.yml`.
3. `make build` reports any mapped check that no longer exists. The weekly drift job warns about this in
   advance.
