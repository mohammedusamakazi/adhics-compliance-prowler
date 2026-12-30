#!/usr/bin/env python3
"""Write the list of AWS check IDs found in a Prowler source checkout.

Usage:
    python scripts/snapshot_checks.py <path-to-prowler-checkout> <label> [--output FILE]

A check counts when prowler/providers/aws/services/<service>/<check>/<check>.py exists,
which is how Prowler's own compliance validator decides that a check exists.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def check_ids(prowler_root: Path) -> list[str]:
    services = prowler_root / "prowler" / "providers" / "aws" / "services"
    if not services.is_dir():
        raise SystemExit(f"not a Prowler checkout: {services} is missing")
    return sorted(
        check_dir.name
        for service_dir in services.iterdir() if service_dir.is_dir() and not service_dir.name.startswith("__")
        for check_dir in service_dir.iterdir() if check_dir.is_dir() and not check_dir.name.startswith("__")
        if (check_dir / f"{check_dir.name}.py").exists()
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("prowler_root", type=Path)
    parser.add_argument("label", help="release label written in the header, e.g. 5.55.0")
    parser.add_argument("--output", type=Path, help="file to write (default: stdout)")
    args = parser.parse_args()

    ids = check_ids(args.prowler_root)
    text = (
        f"# AWS check IDs in Prowler {args.label}.\n"
        "# A check counts when prowler/providers/aws/services/<service>/<check>/<check>.py exists, "
        "as Prowler's own validator defines it.\n"
        "# Regenerate with: python scripts/snapshot_checks.py <path-to-prowler-checkout> <label> --output <file>\n"
        + "\n".join(ids) + "\n"
    )
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
