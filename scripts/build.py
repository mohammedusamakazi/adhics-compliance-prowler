#!/usr/bin/env python3
"""Validate a control mapping and generate its Prowler compliance JSON and coverage report.

Usage:
    python scripts/build.py                 # validate, then write the generated files
    python scripts/build.py --check         # validate, then fail if the committed files are stale
    python scripts/build.py --framework frameworks/adhics_2.0

The only hand-edited inputs are frameworks/<key>/framework.yaml and controls.yaml.
Everything this script writes is generated and must not be edited by hand.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parent.parent
SCHEMA = REPO / "schema" / "controls.schema.json"
SUMMARY_MAX_WORDS = 35
OPERATORS_NEEDING_LIST = {"in", "subset", "superset"}


@dataclass
class Result:
    errors: list[str] = field(default_factory=list)

    def error(self, message: str) -> None:
        self.errors.append(message)

    @property
    def ok(self) -> bool:
        return not self.errors


def load_yaml(path: Path):
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_check_ids(path: Path) -> set[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return {line.strip() for line in lines if line.strip() and not line.startswith("#")}


def load_plugin_check_ids(path: Path) -> set[str]:
    """Checks this pack ships itself, laid out as Prowler's are: services/<service>/<check>/<check>.py."""
    services = path / "services"
    if not services.is_dir():
        return set()
    return {
        check.name
        for service in services.iterdir() if service.is_dir() and not service.name.startswith("__")
        for check in service.iterdir() if check.is_dir() and not check.name.startswith("__")
        if (check / f"{check.name}.py").exists() and (check / f"{check.name}.metadata.json").exists()
    }


def known_checks(framework: dict) -> tuple[set[str], set[str]]:
    """(built-in checks of the pinned Prowler release, checks shipped by this pack)."""
    builtin = load_check_ids(REPO / framework["prowler_checks_snapshot"])
    plugin = load_plugin_check_ids(REPO / framework["plugin_checks"]) if framework.get("plugin_checks") else set()
    return builtin, plugin


def validate(framework: dict, controls: list, known_checks: set[str], plugin_checks: set[str] = frozenset()) -> Result:
    """Return every problem found; an empty result means the mapping is valid.

    `known_checks` are Prowler's built-in checks; `plugin_checks` are the pack's own. Either may be mapped,
    but a pack check must not reuse a built-in name (Prowler would silently run the built-in instead).
    """
    result = Result()
    for clash in sorted(set(plugin_checks) & set(known_checks)):
        result.error(f"pack check '{clash}' has the same name as a Prowler built-in check")
    known_checks = set(known_checks) | set(plugin_checks)

    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    for problem in sorted(Draft202012Validator(schema).iter_errors(controls), key=lambda e: list(e.path)):
        where = "/".join(str(part) for part in problem.path) or "(root)"
        result.error(f"schema: {where}: {problem.message}")
    if not result.ok:
        return result  # semantic rules assume the shape is right

    domains = framework["domains"]
    expected = framework["expected"]

    ids = [c["id"] for c in controls]
    for duplicate in sorted({i for i in ids if ids.count(i) > 1}):
        result.error(f"{duplicate}: duplicate control ID")

    for c in controls:
        cid = c["id"]
        prefix = cid.split()[0]
        if prefix not in domains:
            result.error(f"{cid}: unknown domain code '{prefix}'")
        elif c["domain"] != domains[prefix]:
            result.error(f"{cid}: domain '{c['domain']}' does not match code {prefix} ('{domains[prefix]}')")
        parent_number = cid.split(".")[0]
        if not c["control"].startswith(parent_number + " "):
            result.error(f"{cid}: parent control '{c['control']}' does not start with '{parent_number}'")

        checks = c["checks"]["aws"]
        if c["coverage"] == "manual" and checks:
            result.error(f"{cid}: coverage is manual but checks are listed")
        if c["coverage"] == "partial" and not checks:
            result.error(f"{cid}: coverage is partial but no checks are listed")
        for check in checks:
            if check not in known_checks:
                result.error(f"{cid}: check '{check}' is neither in the Prowler snapshot nor a pack check")

        words = len(c["summary"].split())
        if words > SUMMARY_MAX_WORDS:
            result.error(f"{cid}: summary has {words} words (max {SUMMARY_MAX_WORDS}); keep it a short original summary")

        for guard in c.get("config_requirements", []):
            if guard["Check"] not in checks:
                result.error(f"{cid}: guardrail check '{guard['Check']}' is not one of the control's checks")
            value = guard["Value"]
            if guard["Operator"] in OPERATORS_NEEDING_LIST and not isinstance(value, list):
                result.error(f"{cid}: operator '{guard['Operator']}' needs a list value")
            if guard["Operator"] in {"lte", "gte"} and (isinstance(value, bool) or not isinstance(value, (int, float))):
                result.error(f"{cid}: operator '{guard['Operator']}' needs a number")

    if len(controls) != expected["total"]:
        result.error(f"expected {expected['total']} controls, found {len(controls)}")
    for name, label in ((Counter(c["domain"] for c in controls), "by_domain"),
                        (Counter(c["category"] for c in controls), "by_category")):
        for key, count in expected[label].items():
            if name.get(key, 0) != count:
                result.error(f"{label}: expected {count} for '{key}', found {name.get(key, 0)}")
    service_provider = sum(1 for c in controls if c["service_provider"])
    if service_provider != expected["service_provider"]:
        result.error(f"expected {expected['service_provider']} Service Provider controls, found {service_provider}")

    return result


def to_prowler(framework: dict, controls: list) -> dict:
    """Build the Prowler universal compliance framework document."""
    domain_order = list(framework["domains"].values())
    requirements = []
    for c in controls:
        requirement = {
            "id": c["id"],
            "name": c["name"],
            "description": c["summary"],
            "attributes": {
                "Domain": c["domain"],
                "Control": c["control"],
                "Category": c["category"],
                "ServiceProvider": "Yes" if c["service_provider"] else "No",
                "Coverage": c["coverage"].capitalize(),
                "UAEIAReference": c.get("uae_ia", ""),
                "Rationale": " ".join(c["rationale"].split()),
            },
            "checks": {"aws": list(c["checks"]["aws"])},
        }
        if c.get("config_requirements"):
            requirement["config_requirements"] = c["config_requirements"]
        requirements.append(requirement)

    def attribute(key, label, *, enum=None, required=True, ocsf=True):
        entry = {"key": key, "label": label, "type": "str", "required": required}
        if enum:
            entry["enum"] = enum
        entry["output_formats"] = {"csv": True, "ocsf": ocsf}
        return entry

    return {
        "framework": framework["framework"],
        "name": framework["name"],
        "version": framework["version"],
        "description": " ".join(framework["description"].split()),
        "attributes_metadata": [
            attribute("Domain", "Domain", enum=domain_order),
            attribute("Control", "Control"),
            attribute("Category", "Control Category", enum=["Basic", "Transitional", "Advanced"]),
            attribute("ServiceProvider", "Service Provider Control", enum=["Yes", "No"]),
            attribute("Coverage", "Cloud Evidence Coverage", enum=["Partial", "Manual"]),
            attribute("UAEIAReference", "UAE IA Regulation Reference", required=False),
            attribute("Rationale", "Mapping Rationale", ocsf=False),
        ],
        "outputs": {
            # One row per domain, with PASS/FAIL columns for each ADHICS compliance tier.
            "table_config": {
                "group_by": "Domain",
                "split_by": {"field": "Category", "values": ["Basic", "Transitional", "Advanced"]},
                "labels": {
                    "group_header": "ADHICS domain",
                    "footer_note": (
                        "Cloud checks only evidence part of each control; manual controls need their own "
                        "evidence. See docs/using-the-report.md."
                    ),
                },
            },
            "pdf_config": {
                "language": "en",
                "primary_color": "#121A2B",
                "secondary_color": "#0E7C6B",
                "bg_color": "#F6F5F1",
                "group_by_field": "Domain",
                "sections": domain_order,
            },
        },
        "requirements": requirements,
    }


def coverage_report(framework: dict, controls: list, plugin_checks: set[str] = frozenset()) -> str:
    """Render the human-readable coverage report in Markdown. Checks shipped by this pack are marked."""
    source = framework["source"]
    total = len(controls)
    partial = [c for c in controls if c["coverage"] == "partial"]
    unique_checks = sorted({check for c in controls for check in c["checks"]["aws"]})
    guarded = [c for c in controls if c.get("config_requirements")]

    def pct(part: int, whole: int) -> str:
        return f"{round(100 * part / whole)}%" if whole else "0%"

    lines = [
        f"# Coverage report: {framework['name']}",
        "",
        "> Generated by `scripts/build.py` from `frameworks/"
        f"{framework['key']}/controls.yaml`. Do not edit by hand.",
        "",
        f"Source: {source['publisher']}, {source['title']}, reference `{source['reference']}`, "
        f"effective {source['effective']}. Summaries below are original wording, not the standard's text.",
        "",
        "## At a glance",
        "",
        "| Measure | Value |",
        "|---|---|",
        f"| Controls in the standard | {total} |",
        f"| Controls with cloud evidence (partial) | {len(partial)} ({pct(len(partial), total)}) |",
        f"| Controls that stay manual | {total - len(partial)} ({pct(total - len(partial), total)}) |",
        f"| Distinct Prowler AWS checks used | {len(unique_checks)} |",
        f"| ...of which provided by this pack | {len(set(unique_checks) & set(plugin_checks))} |",
        f"| Controls with configuration guardrails | {len(guarded)} |",
        "",
        "\"Partial\" means the listed checks prove part of the control from AWS configuration. No control is "
        "marked fully covered: every control also asks for policy, process or people evidence that a scan "
        "cannot see.",
        "",
        "## By domain",
        "",
        "| Domain | Controls | Partial | Manual |",
        "|---|---:|---:|---:|",
    ]
    for code, domain in framework["domains"].items():
        in_domain = [c for c in controls if c["domain"] == domain]
        p = sum(1 for c in in_domain if c["coverage"] == "partial")
        lines.append(f"| {code} {domain} | {len(in_domain)} | {p} | {len(in_domain) - p} |")

    lines += ["", "## By category", "", "| Category | Controls | Partial | Manual |", "|---|---:|---:|---:|"]
    for category in ("Basic", "Transitional", "Advanced"):
        in_cat = [c for c in controls if c["category"] == category]
        p = sum(1 for c in in_cat if c["coverage"] == "partial")
        lines.append(f"| {category} | {len(in_cat)} | {p} | {len(in_cat) - p} |")
    sp = [c for c in controls if c["service_provider"]]
    sp_partial = sum(1 for c in sp if c["coverage"] == "partial")
    lines.append(f"| Service Provider set (overlaps the above) | {len(sp)} | {sp_partial} | {len(sp) - sp_partial} |")

    lines += ["", "## Every control", ""]
    for code, domain in framework["domains"].items():
        lines += [f"### {code} {domain}", "", "| ID | Control | Category | SP | Coverage | Prowler checks |",
                  "|---|---|---|:-:|---|---|"]
        for c in (c for c in controls if c["domain"] == domain):
            checks = "<br>".join(
                f"`{check}`" + (" (pack check)" if check in plugin_checks else "") for check in c["checks"]["aws"]
            ) or "none (manual)"
            guard = " (guardrail)" if c.get("config_requirements") else ""
            lines.append(
                f"| {c['id']} | {c['name']} | {c['category']} | {'yes' if c['service_provider'] else ''} | "
                f"{c['coverage']}{guard} | {checks} |"
            )
        lines.append("")
        for c in (c for c in controls if c["domain"] == domain):
            lines += [f"**{c['id']} {c['name']}.** {c['summary']}", "", f"*Why:* {' '.join(c['rationale'].split())}", ""]
    return "\n".join(lines).rstrip() + "\n"


def render_json(document: dict) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def build(framework_dir: Path, check_only: bool) -> int:
    framework = load_yaml(framework_dir / "framework.yaml")
    controls = load_yaml(framework_dir / "controls.yaml")
    builtin, plugin = known_checks(framework)

    result = validate(framework, controls, builtin, plugin)
    if not result.ok:
        print(f"{framework_dir.name}: {len(result.errors)} problem(s)", file=sys.stderr)
        for message in result.errors:
            print(f"  - {message}", file=sys.stderr)
        return 1

    outputs = {
        REPO / framework["outputs"]["json"]: render_json(to_prowler(framework, controls)),
        REPO / framework["outputs"]["coverage_report"]: coverage_report(framework, controls, plugin),
    }
    stale = []
    for path, content in outputs.items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current == content:
            continue
        if check_only:
            stale.append(path.relative_to(REPO))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            print(f"wrote {path.relative_to(REPO)}")
    if stale:
        print("generated files are out of date; run `make build` and commit:", file=sys.stderr)
        for path in stale:
            print(f"  - {path}", file=sys.stderr)
        return 1
    partial = sum(1 for c in controls if c["coverage"] == "partial")
    print(f"{framework['key']}: {len(controls)} controls valid ({partial} partial, {len(controls) - partial} manual)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--framework", action="append", type=Path,
                        help="framework directory (default: every directory under frameworks/)")
    parser.add_argument("--check", action="store_true", help="fail if generated files are stale; write nothing")
    args = parser.parse_args()
    directories = args.framework or sorted(p for p in (REPO / "frameworks").iterdir() if (p / "framework.yaml").exists())
    return max((build(d if d.is_absolute() else REPO / d, args.check) for d in directories), default=0)


if __name__ == "__main__":
    sys.exit(main())
