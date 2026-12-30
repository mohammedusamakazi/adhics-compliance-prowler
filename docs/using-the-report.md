# Using the report

A scan produces three things: a table in the terminal, a CSV and an OCSF JSON file (see
[getting started](getting-started.md#7-find-the-results)). This page explains what they mean and how to
get useful work out of them.

## What each status means

| Status | Meaning | What to do |
|---|---|---|
| `PASS` | A mapped check passed for this resource | Keep the CSV row as evidence for the cloud part of the control |
| `FAIL` | A mapped check failed for this resource, **or** a guardrail found the scan setting looser than ADHICS needs | Read `StatusExtended`: it says which resource and why, or which setting to fix |
| `MANUAL` | The control has no cloud configuration that can evidence it (policies, people, contracts, sites) | Collect evidence outside AWS; see [manual controls](#manual-controls) |

A control is never complete on a PASS alone. Every row carries `Requirements_Attributes_Coverage`:

- **Partial**: the checks prove part of the control from AWS configuration. The rest (a policy, a
  procedure, a record) still needs evidence. `Requirements_Attributes_Rationale` says what the checks
  cover and what stays manual.
- **Manual**: nothing in AWS can evidence it.

No control is marked fully covered, by design: see [ADR 0004](adr/0004-partial-or-manual-never-full.md).

## Which controls apply to you

ADHICS assigns each control to a tier, and an entity complies with the tiers for its type. The CSV has a
`Requirements_Attributes_Category` column so you can filter.

| Your organisation | Controls that apply | Count |
|---|---|---:|
| Any Abu Dhabi healthcare entity | Basic | 59 |
| Hospitals with 1 to 20 beds, and all centres | Basic + Transitional | 98 |
| Hospitals with 21 beds or more, Malaffi, insurers and TPAs | Basic + Transitional + Advanced | 131 |
| Healthcare technology and service providers (EMR vendors, medical-device and app providers) | Controls tagged Service Provider (`Requirements_Attributes_ServiceProvider = Yes`) | 70 |

Check the current text of the standard for your exact obligations; this table summarises section 6 of
ADHICS V2.

## Five useful views of the CSV

Open the CSV in a spreadsheet, or use the commands below (they need only Python).

**1. What is failing, by control**

```bash
python3 - <<'EOF'
import csv, collections, glob
rows = list(csv.DictReader(open(sorted(glob.glob("output/compliance/*_adhics_2.0.csv"))[-1]), delimiter=";"))
fails = collections.Counter(r["Requirements_Id"] for r in rows if r["Status"] == "FAIL")
for control, n in fails.most_common():
    print(f"{control:8} {n} failing resources")
EOF
```

**2. Only your tier**: filter `Requirements_Attributes_Category` (for a 15-bed hospital: Basic and
Transitional).

**3. Service providers**: filter `Requirements_Attributes_ServiceProvider` = `Yes`.

**4. The residency view**: filter `Requirements_Id` for `CS 1.2`, `CO 9.2` and `DP 1.4`. These carry the
UAE region check, key management and encryption.

**5. Your manual work list**: filter `Status` = `MANUAL`. One row per control, each with a summary of
what to show.

> Prowler writes the CSV with `;` as the separator. Spreadsheet tools ask for it on import.

## Fixing failures

Each failing row names the resource (`ResourceId`), the region and the Prowler check (`CheckId`). Prowler's
documentation for each check describes the fix. A sensible order:

1. **Guardrail failures first.** They mean the scan itself was misconfigured: fix the config file and
   re-scan before trusting any other residency result.
2. **Residency and encryption** (CS 1.2, CO 9.2, DP 1.4, SA 3.1): the controls ADHICS is strictest about.
3. **Identity and access** (AC 2.1, AC 2.2, AC 2.3, HR 4.3): MFA, privileged access, unused credentials.
4. **Logging, monitoring and backup** (CO 5.1, CO 6.1, CO 6.2, IM 2.1).
5. Everything else.

Re-scan after fixing. A scheduled scan (nightly or weekly, from CI or a container job) shows the trend
and catches regressions between audits.

## Manual controls

89 of the 131 controls stay manual. A practical way to handle them:

1. Filter the CSV to `MANUAL`, or use the [coverage report](coverage/adhics_2.0.md).
2. For each control, name an owner and the evidence you will show: the approved policy, training
   records, contracts, site photos, test reports.
3. Keep that register next to the scan output, so the assessor gets one pack: the CSV for cloud controls
   and the register for the rest.

## Turning a scan into audit evidence

| Keep | Why |
|---|---|
| The CSV and OCSF files from the scan | Timestamped, per-resource results tied to account and region |
| The config file used | Shows the residency setting and the periods the scan enforced |
| The Prowler and pack versions (`pip show prowler muk-prowler-compliance-packs`) | Makes the result reproducible |
| The manual evidence register | Covers what a scan cannot see |

Store the files in the UAE region, in a bucket with Object Lock, so the evidence itself meets the
standard's residency and integrity expectations.

## What the report does not tell you

- **It is not certification.** Compliance with ADHICS is decided by the Department of Health and its
  assessors. A clean scan is evidence for part of the cloud controls, nothing more.
- It sees **AWS configuration only**: not operating systems, applications, endpoints, medical devices,
  on-premises networks or other clouds.
- Some checks show a capability is switched on (for example GuardDuty), not that people respond to what
  it finds.
- Known limits of individual mappings (the region-policy check, KMS key custody, global services) are in
  the [mapping method](mapping-method.md#known-limits).
