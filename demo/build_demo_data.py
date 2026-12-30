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


def summarise(rows: list[dict]) -> dict:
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
    for cid, c in controls.items():
        status[cid] = "fail" if c["fail"] else "pass" if c["pass"] else "manual" if c["manual"] else "muted"
    live = [f for f in findings.values() if not f["muted"]]
    return {
        "status": status,
        "counts": {k: sum(1 for v in status.values() if v == k) for k in ("fail", "pass", "manual", "muted")},
        "failing_findings": sum(1 for r in rows if r["STATUS"] == "FAIL" and r["MUTED"] != "True"),
        "muted_findings": sum(1 for r in rows if r["MUTED"] == "True"),
        "findings": sorted(findings.values(), key=lambda f: (f["status"] != "FAIL", f["muted"], f["check"])),
        "assessed": rows[0]["ASSESSMENTDATE"] if rows else "",
        "live_findings": len(live),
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
    with (args.scans / "builtin" / "builtin.csv").open(encoding="utf-8", newline="") as handle:
        builtin = [{"status": r["STATUS"], "message": r["STATUS_EXTENDED"]} for r in csv.DictReader(handle, delimiter=";")]

    data = {
        "controls": controls,
        "scans": [summarise(scan_rows(args.scans, n)) for n in (1, 2, 3)],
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
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    s = data["scans"]
    print("controls failing:", [x["counts"]["fail"] for x in s], "failing findings:", [x["failing_findings"] for x in s],
          "muted:", [x["muted_findings"] for x in s])


if __name__ == "__main__":
    main()
