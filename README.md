# ADHICS Compliance for Prowler

[![ci](https://github.com/mohammedusamakazi/adhics-compliance-prowler/actions/workflows/ci.yml/badge.svg)](https://github.com/mohammedusamakazi/adhics-compliance-prowler/actions/workflows/ci.yml)
[![Prowler 5.55.0](https://img.shields.io/badge/Prowler-5.55.0-121A2B)](https://github.com/prowler-cloud/prowler/releases/tag/5.55.0)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-0E7C6B)](LICENSE)

**ADHICS V2 compliance checks for AWS.** The Abu Dhabi Healthcare Information and Cyber Security
Standard (ADHICS) from the Department of Health, Abu Dhabi, as a framework for the open-source Prowler
cloud security scanner. Install it next to Prowler and one command reports every ADHICS control against
your AWS accounts: what passes, what fails and why, and what still needs evidence outside the cloud.

![ADHICS Compliance for Prowler: map, validate, prove, install, scan](docs/diagrams/hero.svg)

**[Watch the demo](https://mohammedusamakazi.github.io/adhics-compliance-prowler/)**: a narrated, five-minute
walkthrough in ten practical steps. It installs the pack, scans an AWS organisation, fixes data residency
and encryption from the terminal, scans again and hands the evidence to an auditor. Every command and
result is real output from Prowler and this pack, run in CI against a simulated AWS organisation
([how it is built](demo/README.md)).

## The problem

Every organisation in Abu Dhabi that handles health information must comply with **ADHICS V2**, the
Department of Health's Healthcare Information and Cyber Security Standard (effective August 2024). That
covers hospitals, clinics and centres, insurers and claims administrators, and the **technology
providers** that serve them: EMR vendors, telehealth and medical-device platforms. The standard has
**131 controls in 11 domains**, and its cloud controls are strict: data, backups and disaster recovery
hosted in the UAE, encryption everywhere, keys the cloud provider does not control.

Today, a security or compliance team proves this by hand: reading the standard, deciding which cloud
settings matter for each control, checking them account by account, and keeping the results in
spreadsheets that are out of date by the next audit. Prowler, a widely used open-source cloud scanner,
already automates this for CIS, ISO 27001, HIPAA and dozens of other frameworks, but it has nothing for
ADHICS.

## What this pack gives you

- **ADHICS inside Prowler.** `prowler aws --compliance adhics_2.0` lists each control with `PASS`,
  `FAIL` or `MANUAL`, grouped by ADHICS domain, as a terminal table, a CSV and an OCSF JSON file.
- **An honest mapping.** 40 controls are linked to 138 Prowler checks, each with a written reason, and
  only checks whose failure means a real ADHICS gap are used. The other 91 are marked manual (policies,
  people, contracts, sites) instead of being hidden. No control is ever marked fully covered.
- **A strict UAE residency check.** The pack adds its own Prowler check: it passes only when a service
  control policy attached to the organization root denies every region except `me-central-1`. Prowler's
  built-in region check also passes policies that allow other regions or are attached to nothing.
- **A residency guardrail.** Unless the scan is configured for exactly the UAE region, the residency
  controls fail with a reason, so a default scan cannot pass them by accident.
- **Filters for your obligations.** Every row carries the control's tier (Basic, Transitional,
  Advanced) and whether it applies to service providers; the terminal table splits each domain by tier.
- **A report you can read without running anything:** the [coverage report](docs/coverage/adhics_2.0.md)
  lists every control, its checks and why.

The result: a repeatable, timestamped evidence set for the cloud part of ADHICS that you can re-run
whenever you like, plus a clear list of what has to be evidenced another way.

## How it works

```mermaid
flowchart LR
    yaml["controls.yaml<br/>131 reviewed entries"] --> build{{"build.py<br/>validate + generate"}}
    build --> json["adhics_2.0.json<br/>Prowler framework"]
    json --> pkg["pip package<br/>framework + region check<br/>via entry points"]
    pkg --> prowler["Prowler CLI"]
    prowler -- "read-only API calls" --> aws[("AWS accounts")]
    prowler --> out["table · CSV · OCSF<br/>PASS · FAIL · MANUAL"]

    classDef navy fill:#121A2B,stroke:#121A2B,color:#F6F5F1
    classDef teal fill:#E3F0EC,stroke:#0E7C6B,color:#121A2B
    class build,prowler navy
    class json,pkg teal
```

The mapping lives in one readable YAML file. A build step validates it (schema, rules, check names
against the pinned Prowler release, counts against the standard) and generates the Prowler framework
file. The package registers that file, and the pack's own region check, through Prowler's plug-in entry
points, so Prowler loads both like built-ins without any change to Prowler. Full detail: [architecture](docs/architecture.md).

## Quick start

Needs Python 3.10 to 3.13 and read-only AWS credentials.

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install "prowler==5.55.0" \
  "adhics-compliance-prowler @ git+https://github.com/mohammedusamakazi/adhics-compliance-prowler@v0.2.1"
prowler aws --list-compliance | grep adhics          # no AWS access needed
curl -fsSLO https://raw.githubusercontent.com/mohammedusamakazi/adhics-compliance-prowler/v0.2.1/examples/prowler-config-uae.yaml
prowler aws --compliance adhics_2.0 --config-file prowler-config-uae.yaml
```

Results land in `output/compliance/`. Step-by-step instructions, AWS permissions and troubleshooting:
[getting started](docs/getting-started.md). How to read, filter and act on the results:
[using the report](docs/using-the-report.md).

## What to look at

| If you want to see | Look at |
|---|---|
| The mapping itself, control by control | [`frameworks/adhics_2.0/controls.yaml`](frameworks/adhics_2.0/controls.yaml) or the [coverage report](docs/coverage/adhics_2.0.md) |
| How the mapping is kept correct | [`scripts/build.py`](scripts/build.py), [`schema/controls.schema.json`](schema/controls.schema.json), [`tests/`](tests/) |
| Proof against real Prowler, without an AWS account | [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`scripts/verify_with_prowler.py`](scripts/verify_with_prowler.py) |
| The residency check and guardrail | [architecture, section 5](docs/architecture.md#5-the-residency-check-and-its-guardrail), [ADR 0006](docs/adr/0006-uae-residency-guardrail.md), [ADR 0010](docs/adr/0010-ship-a-strict-region-check.md), [the check](src/adhics_compliance_prowler/region_policy.py) |
| How each check was chosen, and the limits | [mapping method](docs/mapping-method.md) |

## Documentation

| Page | For |
|---|---|
| [Architecture](docs/architecture.md) | Context, components, build and scan data flow, guardrail, CI, user workflow, tools |
| [Getting started](docs/getting-started.md) | Installing, configuring and running a scan |
| [Using the report](docs/using-the-report.md) | Statuses, tiers, useful filters, fixing failures, manual controls, audit evidence |
| [Mapping method](docs/mapping-method.md) | The mapping rule, coverage, known limits, changing the mapping |
| [Tech stack](docs/tech-stack.md) | Each tool, why, and the alternatives |
| [Decision records](docs/adr/README.md) | The decisions that shape the pack, including the ones later replaced |
| [What I'd do in production](docs/production.md) | Assessor review, continuous scans in the UAE, evidence register, upstream contribution |

## Design decisions

| ADR | Decision |
|---|---|
| [0001](docs/adr/0001-prowler-universal-format-as-a-plug-in.md) | Prowler universal format, installed as a plug-in |
| [0002](docs/adr/0002-yaml-source-generated-json.md) | YAML is the only hand-edited source; JSON and report are generated and checked |
| [0003](docs/adr/0003-original-summaries-not-the-standards-text.md) | IDs and titles from the standard, summaries in our own words |
| [0004](docs/adr/0004-partial-or-manual-never-full.md) | Coverage is partial or manual, never full |
| [0005](docs/adr/0005-a-failing-check-must-mean-a-real-gap.md) | A check is linked only if its failure means a real ADHICS gap |
| [0006](docs/adr/0006-uae-residency-guardrail.md) | Region setting forced to exactly the UAE region |
| [0007](docs/adr/0007-apache-2-licence.md) | Apache-2.0 licence |
| [0008](docs/adr/0008-pin-prowler-and-watch-for-drift.md) | Pin one Prowler release, watch the latest code weekly |
| [0009](docs/adr/0009-follow-appendix-2-counts.md) | Follow the per-control table where the standard's totals disagree (superseded by 0011) |
| [0010](docs/adr/0010-ship-a-strict-region-check.md) | Ship a strict region check as a Prowler plug-in check |
| [0011](docs/adr/0011-categories-follow-the-body-of-the-standard.md) | Take each control's category from the body of the standard |

## Limits

A scan is evidence, not certification: compliance with ADHICS is decided by the Department of Health and
its assessors. The pack sees AWS configuration only, and some mappings have documented limits (region
policy exemptions, key custody, global services). Read the [known limits](docs/mapping-method.md#known-limits)
before relying on a result.

## Licence and notice

Apache-2.0. The pack includes control identifiers, short titles and categories from ADHICS V2, with
summaries written for this project; the standard's text is not reproduced. This project is independent
and not affiliated with or endorsed by the Department of Health, Abu Dhabi, or by Prowler. See
[NOTICE](NOTICE).
