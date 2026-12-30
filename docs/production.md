# What I'd do in production

This repository is a working pack proven in CI. Running it for a real healthcare organisation, or making
it the community's ADHICS framework, would add the following.

## Make the evidence trustworthy

- **Have an ADHICS assessor review the mapping.** The mapping is one engineer's reading of the standard.
  A review by someone who assesses entities against ADHICS would confirm or correct each link, and the
  review would be recorded in the repository.
- **Close the region-policy gap upstream.** Prowler's `organizations_scp_check_deny_regions` confirms a
  policy covers the listed regions; it does not prove every other region is blocked. A stricter check, or
  an option on this one, that proves an allow-list would turn the documented limit into evidence. That is
  a contribution to Prowler itself, discussed with its maintainers first.
- **Distinguish key custody.** A check that tells imported key material and external key stores apart
  from standard KMS keys would strengthen CS 1.2.

## Run it continuously, inside the UAE

- **Scheduled scans across the organisation**: a container job (for example ECS on Fargate, triggered by
  EventBridge) in `me-central-1`, assuming a read-only role in each account, running nightly.
- **Evidence storage**: CSV and OCSF output in an S3 bucket in `me-central-1` with Object Lock and a
  retention period that matches the entity's records policy.
- **Send findings where people work**: Prowler can send findings to AWS Security Hub (`--security-hub`),
  and OCSF output loads into most SIEMs. Route new FAILs on residency and encryption controls to the
  on-call channel.
- **Track the trend**: keep the per-domain PASS and FAIL counts over time, so a regression between audits
  is visible the day it happens.

## Cover the manual 68%

- **An evidence register** generated from the same YAML: one row per manual control with an owner, the
  evidence expected and a review date, exported next to each scan.
- **Link evidence to controls**: policy documents and training records stored with the control ID, so
  the assessor gets one package.

## Keep the pack current

- **Watch for ADHICS changes.** The standard's next revision is due in May 2027. The YAML structure,
  counts in `framework.yaml` and the build rules make a revision a reviewed diff, not a rewrite.
- **Publish releases properly**: tagged versions, a changelog, the wheel published to PyPI with trusted
  publishing, and signed build provenance.
- **Propose the framework upstream**: the JSON already uses Prowler's universal format; contributing it
  to Prowler, after agreeing it with the maintainers, would make it available to every Prowler user
  without an extra install.

## Beyond AWS

- **Azure and Google Cloud mappings** in the same file: the universal format holds checks for several
  providers per requirement, so one ADHICS framework can serve all three.
- **Neighbouring standards** that share structure with ADHICS (the UAE Information Assurance Standard it
  references, and other GCC healthcare and cloud standards) reuse the same build, schema and CI.
