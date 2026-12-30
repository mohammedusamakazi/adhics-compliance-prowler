"""Turn the scan outputs into the walkthrough page's data file.

Reads what demo/simulate_and_scan.py saved (Prowler's own terminal output and compliance CSVs) and the
pack's framework JSON, and writes one JSON file for the page. Terminal text is kept as Prowler printed
it; only the runner's long working-folder paths are shortened to "./".
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNNER_PATH = re.compile(r"/home/runner/work/[^/\s]+/[^/\s]+/")
SITE_PACKAGES = re.compile(r"/opt/hostedtoolcache/\S+/site-packages/")


def tidy(text: str) -> list[str]:
    text = RUNNER_PATH.sub("./", text)
    text = SITE_PACKAGES.sub("<site-packages>/", text)
    return text.rstrip().splitlines()


def scan_rows(folder: Path, n: int) -> list[dict]:
    path = folder / f"scan-{n}" / "compliance" / f"muk-health-scan-{n}_adhics_2.0.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle, delimiter=";"))


def summarise(rows: list[dict], all_ids: list[str]) -> dict:
    controls: dict[str, dict] = {}
    findings: dict[tuple, dict] = {}
    for r in rows:
        c = controls.setdefault(r["REQUIREMENTS_ID"], {"fail": 0, "pass": 0, "muted": 0, "manual": False})
        if r["CHECKID"] == "manual":
            c["manual"] = True
            continue
        if r["MUTED"] == "True":
            c["muted"] += 1
        elif r["STATUS"] == "FAIL":
            c["fail"] += 1
        elif r["STATUS"] == "PASS":
            c["pass"] += 1
        key = (r["CHECKID"], r["RESOURCEID"], r["REGION"], r["STATUS"], r["MUTED"])
        f = findings.setdefault(key, {"check": r["CHECKID"], "resource": r["RESOURCEID"], "region": r["REGION"],
                                      "status": r["STATUS"], "muted": r["MUTED"] == "True",
                                      "message": r["STATUSEXTENDED"], "controls": []})
        if r["REQUIREMENTS_ID"] not in f["controls"]:
            f["controls"].append(r["REQUIREMENTS_ID"])
    status = {}
    for cid in all_ids:  # a control whose checks found no resources has no rows at all: "none"
        c = controls.get(cid)
        status[cid] = ("none" if c is None else "fail" if c["fail"] else "pass" if c["pass"]
                       else "manual" if c["manual"] else "muted")
    live = [f for f in findings.values() if not f["muted"]]
    return {
        "status": status,
        "counts": {k: sum(1 for v in status.values() if v == k) for k in ("fail", "pass", "manual", "muted", "none")},
        # Unique findings (a finding maps to several controls), the same numbers Prowler prints.
        "failing_findings": sum(1 for f in findings.values() if f["status"] == "FAIL" and not f["muted"]),
        "passing_findings": sum(1 for f in findings.values() if f["status"] == "PASS" and not f["muted"]),
        "muted_findings": sum(1 for f in findings.values() if f["muted"]),
        "findings": sorted(findings.values(), key=lambda f: (f["status"] != "FAIL", f["muted"], f["check"])),
        "assessed": rows[0]["ASSESSMENTDATE"] if rows else "",
        "live_findings": len(live),
    }


def facts(data: dict) -> dict:
    """The numbers the narration speaks, all taken from the scans and the pack."""
    s1, s2, s3 = data["scans"]
    controls = data["controls"]
    flipped = lambda a, b: sorted(k for k in a["status"] if a["status"][k] == "fail" and b["status"].get(k) == "pass")
    extra = sorted({r for r in data["region_policy"]["before_regions"]} - {"me-central-1"})
    return {
        "controls": len(controls),
        "domains": len({c["domain"] for c in controls}),
        "checks": len({c for x in controls for c in x["checks"]}),
        "manual": sum(1 for c in controls if not c["checks"]),
        "bt": sum(1 for c in controls if c["tier"] in ("Basic", "Transitional")),
        "sp": sum(1 for c in controls if c["sp"]),
        "sp_manual": sum(1 for c in controls if c["sp"] and not c["checks"]),
        "s1_pf": s1["passing_findings"], "s3_pf": s3["passing_findings"],
        "s1_fail": s1["counts"]["fail"], "s1_pass": s1["counts"]["pass"],
        "s1_none": s1["counts"]["none"] + s1["counts"]["muted"],
        "s2_fail": s2["counts"]["fail"], "s3_fail": s3["counts"]["fail"], "s3_pass": s3["counts"]["pass"],
        "s1_ff": s1["failing_findings"], "s2_ff": s2["failing_findings"], "s3_ff": s3["failing_findings"],
        "muted": s3["muted_findings"],
        "r1_flipped": " and ".join(flipped(s1, s2)), "r2_flipped": " and ".join(flipped(s2, s3)),
        "extra_region": ", ".join(extra),
        "scan_seconds": round(sum(data["seconds"][f"scan-{n}"] for n in (1, 2, 3)) / 3),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scans", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    pack = json.loads((REPO / "src" / "adhics_compliance_prowler" / "universal" / "adhics_2.0.json").read_text(encoding="utf-8"))
    controls = [{
        "id": r["id"], "summary": r["description"], "domain": r["attributes"]["Domain"],
        "name": r["attributes"]["Control"], "tier": r["attributes"]["Category"],
        "sp": r["attributes"]["ServiceProvider"] == "Yes", "coverage": r["attributes"]["Coverage"],
        "checks": r["checks"].get("aws", []),
    } for r in pack["requirements"]]

    run = json.loads((args.scans / "run.json").read_text(encoding="utf-8"))
    terminal = {name: tidy((args.scans / f"{name}.txt").read_text(encoding="utf-8"))
                for name in ("list-compliance", "list-requirements", "scan-1", "scan-2", "scan-3", "builtin-region-check")}
    # The page shows only the start of the two listings.
    terminal["list-compliance"] = terminal["list-compliance"][:8]
    terminal["list-requirements"] = terminal["list-requirements"][:12]
    with (args.scans / "builtin" / "builtin.csv").open(encoding="utf-8", newline="") as handle:
        builtin = [{"status": r["STATUS"], "message": r["STATUS_EXTENDED"]} for r in csv.DictReader(handle, delimiter=";")]

    data = {
        "controls": controls,
        "scans": [summarise(scan_rows(args.scans, n), [c["id"] for c in controls]) for n in (1, 2, 3)],
        "terminal": terminal,
        "builtin_region_check": builtin,
        "steps": run["steps"],
        "seconds": run["seconds"],
        "regions": run["regions"],
        "versions": {m.group(1): m.group(2) for m in re.finditer(r"Name: (\S+)\nVersion: (\S+)", run["pip_show"])},
        # Scan 1's policy was the repository example with Ireland added to its region list (see
        # simulate_and_scan.region_policy); the fix attached the example itself.
        "region_policy": {
            "after": json.loads((REPO / "examples" / "scp-deny-outside-uae.json").read_text(encoding="utf-8")),
            "before_regions": run["regions"][::-1] if run["regions"][0] != "me-central-1" else run["regions"],
        },
    }
    # The page's totals must be the ones Prowler printed, e.g. "64.86% (24) FAIL │ 27.03% (10) PASS │ 8.11% (3) MUTED".
    for n, scan in enumerate(data["scans"], 1):
        line = [l for l in terminal[f"scan-{n}"] if "FAIL" in l and "MUTED" in l][-1]
        printed = [int(x) for x in re.findall(r"\((\d+)\)", line)]
        mine = [scan["failing_findings"], scan["passing_findings"], scan["muted_findings"]]
        if printed != mine:
            raise SystemExit(f"scan {n}: Prowler printed {printed}, the walkthrough counted {mine}")
    data["files"] = {
        "prowler-config-uae.yaml": (REPO / "examples" / "prowler-config-uae.yaml").read_text(encoding="utf-8"),
        "demo/mutelist-demo.yaml": (REPO / "demo" / "mutelist-demo.yaml").read_text(encoding="utf-8"),
    }
    data["cli"] = {item["id"]: {"cmd": item["cmd"], "out": tidy(item["out"])}
                   for item in json.loads((args.scans / "cli.json").read_text(encoding="utf-8"))}
    data["facts"] = facts(data)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    s = data["scans"]
    print("controls failing:", [x["counts"]["fail"] for x in s], "failing findings:", [x["failing_findings"] for x in s],
          "muted:", [x["muted_findings"] for x in s])


if __name__ == "__main__":
    main()
