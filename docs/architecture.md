# Architecture

This page explains how the pack is built, how it reaches Prowler, and what happens during a scan. It is
written for anyone who wants to understand the moving parts before using or changing them.

- [1. Context: who uses it and what it touches](#1-context-who-uses-it-and-what-it-touches)
- [2. Components](#2-components)
- [3. Build-time data flow](#3-build-time-data-flow)
- [4. Scan-time data flow](#4-scan-time-data-flow)
- [5. The residency guardrail](#5-the-residency-check-and-its-guardrail)
- [6. CI workflow](#6-ci-workflow)
- [7. User workflow](#7-user-workflow)
- [8. Tools used](#8-tools-used)
- [9. Repository layout](#9-repository-layout)

## 1. Context: who uses it and what it touches

```mermaid
flowchart LR
    eng["Security or platform engineer<br/>at a healthcare entity or<br/>healthcare technology provider"]
    auditor["Internal auditor or<br/>ADHICS assessor"]
    subgraph local["Engineer's machine or a CI runner"]
        prowler["Prowler CLI 5.55.0"]
        pack["This pack<br/>(pip plug-in)"]
    end
    aws[("AWS accounts<br/>read-only API")]
    out["Report files<br/>CSV · OCSF JSON · table"]

    eng -- "installs and runs" --> prowler
    pack -- "framework file and region check,<br/>found through entry points" --> prowler
    prowler -- "Describe / List / Get calls" --> aws
    prowler --> out
    out -- "evidence for cloud controls,<br/>list of manual controls" --> auditor

    classDef navy fill:#121A2B,stroke:#121A2B,color:#F6F5F1
    classDef teal fill:#E3F0EC,stroke:#0E7C6B,color:#121A2B
    class prowler navy
    class pack teal
```

The pack holds no credentials, runs no code during a scan and never talks to AWS itself. It is a data
file (the framework definition) plus the Python package metadata that lets Prowler find it. Everything
that touches AWS is Prowler's own, read-only code.

## 2. Components

| Component | Path | Role |
|---|---|---|
| Framework metadata | `frameworks/adhics_2.0/framework.yaml` | Name, version and source of the standard; expected counts per domain and category; output paths |
| Control mapping | `frameworks/adhics_2.0/controls.yaml` | **The only hand-edited source.** One entry per ADHICS control: ID, title, domain, category, original summary, coverage, Prowler checks, guardrails, rationale |
| Schema | `schema/controls.schema.json` | JSON Schema for one mapping entry (types, patterns, allowed values, no unknown fields) |
| Check snapshot | `data/prowler-aws-checks-5.55.0.txt` | The 687 AWS check IDs in the pinned Prowler release, so validation needs no Prowler install |
| Build tool | `scripts/build.py` | Validates the mapping, then writes the Prowler JSON and the coverage report; `--check` fails if they are stale |
| Prowler framework | `src/adhics_compliance_prowler/universal/adhics_2.0.json` | Generated. Prowler's universal compliance format, shipped inside the package |
| Coverage report | `docs/coverage/adhics_2.0.md` | Generated. Every control with its checks and the reason, readable without running anything |
| Plug-in registration | `pyproject.toml` | Entry point `prowler.compliance.universal`, pointing Prowler at the folder holding the JSON |
| Prowler verification | `scripts/verify_with_prowler.py` | Runs in CI with real Prowler installed: loader, discovery, guardrails, config file |
| Examples | `examples/` | A scan configuration for the UAE and a starting-point region-restriction policy |

## 3. Build-time data flow

How a change to the mapping becomes a release-ready package.

```mermaid
flowchart LR
    std["ADHICS V2 standard<br/>(read by the maintainer,<br/>never stored in the repo)"]
    yaml["controls.yaml<br/>framework.yaml"]
    schema["controls.schema.json"]
    snap["Prowler check snapshot<br/>687 AWS checks"]
    build{{"scripts/build.py"}}
    json["adhics_2.0.json<br/>Prowler framework"]
    report["coverage report<br/>Markdown"]
    wheel["Python wheel<br/>with entry point"]

    std -.->|"IDs, titles, categories,<br/>summaries in own words"| yaml
    yaml --> build
    schema --> build
    snap --> build
    build -- "valid" --> json
    build -- "valid" --> report
    json --> wheel

    classDef navy fill:#121A2B,stroke:#121A2B,color:#F6F5F1
    classDef teal fill:#E3F0EC,stroke:#0E7C6B,color:#121A2B
    class build navy
    class json,wheel teal
```

`scripts/build.py` refuses to write anything unless every rule holds:

| Rule | Why it exists |
|---|---|
| Each entry matches the schema (no unknown fields, no "full" coverage) | Typos and overclaiming fail early |
| IDs are unique; domain code, domain name and parent control agree | The structure mirrors the standard |
| `manual` has no checks; `partial` has at least one | Coverage and checks cannot contradict each other |
| Every check exists in the pinned Prowler release | A renamed or removed check is caught before users see it |
| Summaries have at most 35 words | Summaries stay short and in our own words, not copies of the standard |
| Guardrails name a mapped check and use valid operators and values | Prowler would otherwise ignore or reject them |
| Totals per domain, per category and for Service Provider match `framework.yaml` | Nothing is dropped or added by accident |

The JSON and the report are generated, deterministic and committed. CI runs `make check` to prove that
the committed files match the mapping.

## 4. Scan-time data flow

What happens inside Prowler when someone runs `prowler aws --compliance adhics_2.0`.

```mermaid
sequenceDiagram
    autonumber
    actor Eng as Engineer
    participant P as Prowler CLI
    participant EP as Entry point<br/>prowler.compliance.universal
    participant AWS as AWS APIs (read-only)

    Eng->>P: prowler aws --compliance adhics_2.0 --config-file uae.yaml
    P->>EP: discover installed framework folders
    EP-->>P: adhics_compliance_prowler/universal/adhics_2.0.json
    P->>P: load and validate the framework (131 requirements)
    P->>P: select only the checks the framework maps
    P->>AWS: run the checks in every enabled region
    AWS-->>P: resource configuration
    P->>P: each finding PASS or FAIL per resource
    P->>P: map findings to ADHICS requirements, and requirements with no checks become MANUAL
    P->>P: apply guardrails: a looser scan setting forces FAIL with a reason
    P-->>Eng: terminal table grouped by domain
    P-->>Eng: output/compliance/…_adhics_2.0.csv and .ocsf.json
```

Prowler 5.55.0 writes, for the ADHICS framework:

- a **terminal table** with PASS and FAIL counts per ADHICS domain,
- a **CSV** with one row per requirement and resource: the requirement ID, its attributes (`Domain`,
  `Control`, `Category`, `ServiceProvider`, `Coverage`, `UAEIAReference`, `Rationale`), the status
  (`PASS`, `FAIL` or `MANUAL`), the resource, the region and the check,
- an **OCSF JSON** file with the same results in the Open Cybersecurity Schema Framework format, for a
  SIEM or a data lake.

## 5. The residency check and its guardrail

ADHICS requires health data, backups and disaster recovery to stay in the UAE (CS 1.2, CO 9.2, DP 1.4).
On AWS that is shown by an AWS Organizations service control policy (SCP) that denies requests to every
region except `me-central-1`.

Prowler's built-in check, `organizations_scp_check_deny_regions`, is too loose to evidence that. It
passes a policy that also allows other regions, a policy that only *allows* regions (which restricts
nothing in an SCP), and a policy that is attached to nothing. So the pack ships its own check,
`organizations_scp_denies_regions_outside_allowlist`, as a Prowler plug-in (installed with the pack, no
change to Prowler). It reads the same scan setting, `organizations_enabled_regions`, and passes only when
a policy denies every region except exactly that list and is attached to the organization root. Two
guardrails (`config_requirements`) then require that list to be exactly `[me-central-1]`.

```mermaid
flowchart TD
    start(["Scan"]) --> q1{"organizations_enabled_regions<br/>exactly [me-central-1]?"}
    q1 -- "empty (Prowler default),<br/>extra or wrong region" --> fail1["Whole requirement FAIL<br/>reason names the setting to fix"]
    q1 -- "yes" --> q2{"SCP that denies all actions<br/>on all resources outside<br/>exactly those regions?"}
    q2 -- "no, or it also allows<br/>another region" --> fail2["Check FAIL<br/>names the extra regions"]
    q2 -- "yes" --> q3{"attached to the<br/>organization root?"}
    q3 -- "not attached" --> fail3["Check FAIL"]
    q3 -- "only some OUs<br/>or accounts" --> manual["Check MANUAL<br/>confirm every workload<br/>account is covered"]
    q3 -- "yes" --> pass["Check PASS<br/>lists NotAction exemptions<br/>and principal conditions"]

    classDef bad fill:#FFFFFF,stroke:#121A2B,color:#121A2B,stroke-dasharray:4 3
    classDef good fill:#E3F0EC,stroke:#0E7C6B,color:#121A2B
    class fail1,fail2,fail3,manual bad
    class pass good
```

When a guardrail fails, Prowler turns **every** row of that requirement into FAIL, including rows from
other checks that passed. A scan with the wrong setting cannot report residency as met.

Limits that stay, and that the check's message and the rationale state:

1. **Exemptions are reported, not judged.** Real region policies exempt global services with `NotAction`
   and let audit or break-glass roles through with a principal condition, as the repository's example
   does. The check passes such a policy and lists the exemptions so a person reviews them once.
2. **Global services** such as IAM, CloudFront and Route 53 have no region and need separate review.
3. **Reading policies needs the right account.** If the credentials cannot list SCPs (a member account),
   the check reports MANUAL. Run it from the management account or a delegated administrator.
4. A custom config file that leaves `organizations_enabled_regions` out entirely skips Prowler's guardrail
   evaluation; the pack's check still fails, because it treats a missing list as empty.

## 6. CI workflow

```mermaid
flowchart LR
    push(["push or pull request"]) --> b
    subgraph b["job: build"]
        b1["make check<br/>mapping valid,<br/>generated files current"] --> b2["make test<br/>unit tests"] --> b3["make wheel"]
    end
    b3 -- "wheel artifact" --> p
    subgraph p["job: prowler (pinned 5.55.0, Python 3.10 / 3.12 / 3.13)"]
        p1["snapshot matches<br/>Prowler source"] --> p2["Prowler's own<br/>compliance validator"] --> p3["pip install prowler<br/>+ wheel"] --> p4["verify_with_prowler.py<br/>loader · discovery ·<br/>guardrails · config"] --> p6["region check in Prowler<br/>simulated organisation<br/>(moto)"] --> p5["prowler aws<br/>--list-compliance<br/>--list-checks"]
    end
    cron(["weekly schedule"]) --> d["drift: install Prowler master,<br/>run every step above,<br/>check diff in the job summary"]
```

| Workflow | When | What it proves |
|---|---|---|
| `ci.yml` | every push and pull request | The mapping is valid, the committed outputs are current, the unit tests pass, and the real pinned Prowler loads, discovers and evaluates the pack. No AWS account or credentials are involved |
| `drift.yml` | weekly and on demand | The pack still passes Prowler's validator on Prowler's latest code; lists AWS checks added or removed since the pinned release |
| `diagrams.yml` | when docs or diagrams change | Every Mermaid diagram in the docs renders without errors |

## 7. User workflow

```mermaid
flowchart LR
    a["1 · Install<br/>Prowler + pack"] --> b["2 · Configure<br/>UAE region,<br/>own periods"] --> c["3 · Scan<br/>read-only<br/>credentials"] --> d["4 · Fix FAILs<br/>re-scan"] --> e["5 · Collect evidence<br/>for MANUAL controls"] --> f["6 · Hand over<br/>CSV + manual<br/>evidence"]
    d -.->|"schedule it:<br/>nightly or weekly"| c
```

The full walk-through is in [getting started](getting-started.md); how to read and use the results is in
[using the report](using-the-report.md).

## 8. Tools used

| Tool | Version | Used for | Why this one |
|---|---|---|---|
| Prowler | 5.55.0 (pinned) | The scanner the pack plugs into | Open source (Apache-2.0), widely used, 687 AWS checks, supports compliance plug-ins and guardrails |
| Python | 3.10 to 3.13 | Build tool, tests, package | Prowler's own supported range |
| PyYAML | 6.0.5 | Reading the mapping | Readable mapping files for reviewers |
| jsonschema | 4.26.0 | Validating each mapping entry | Standard JSON Schema 2020-12 |
| pytest | 9.2.0 | Unit tests | Plain, well known |
| moto | 5.1.11 | Simulated AWS organisation for the region check | What Prowler uses to test its own checks |
| hatchling, build | 1.33.0, 1.6.1 | Building the wheel | Standard Python packaging, no setup.py |
| GitHub Actions | `ubuntu-24.04` runners | CI, drift watch, diagram rendering | Free for public repositories, next to the code |
| Mermaid CLI | 11.17.1 | Checking diagrams render | GitHub renders Mermaid inline, so the docs stay text |

More on the choices and their alternatives: [tech stack](tech-stack.md) and the [decision records](adr/).

## 9. Repository layout

```text
frameworks/adhics_2.0/     framework.yaml, controls.yaml   (edit these)
schema/                    controls.schema.json
data/                      Prowler check snapshot for the pinned release
scripts/                   build.py, snapshot_checks.py, verify_with_prowler.py
src/adhics_compliance_prowler/     the installable package; universal/adhics_2.0.json is generated
docs/                      architecture, guides, ADRs, coverage report (generated), diagrams
examples/                  UAE scan config, region-restriction policy
tests/                     unit tests and a small fixture framework
.github/workflows/         ci.yml, drift.yml, diagrams.yml
```
