"""Produce the walkthrough's data: real Prowler and this pack against a simulated AWS organisation.

A moto server stands in for AWS. Each scan is a fresh `prowler` process pointed at it through
AWS_ENDPOINT_URL (Prowler supports this), so every scan reads the current state, as a real one would.

The story, for a fictional clinic-software company, MUK Health:
  scan 1  baseline: a region policy that also allows Ireland, an unencrypted EBS volume and snapshot,
          an unencrypted database
  fix 1   replace the region policy with examples/scp-deny-outside-uae.json
  scan 2
  fix 2   default EBS encryption on, volume and snapshot replaced, database restored encrypted
  scan 3

Everything written to the output folder is what Prowler printed or wrote. Nothing is edited.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

# Must be set before moto loads: without it the simulator preloads public images and their snapshots.
os.environ["MOTO_AMIS_PATH"] = str(Path(__file__).resolve().parent / "no-amis.json")

import boto3  # noqa: E402
from moto.server import ThreadedMotoServer  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
UAE, IRELAND = "me-central-1", "eu-west-1"
REGIONS = [UAE, IRELAND]
PORT = 5055
PG_VERSION = "16.4"
DEMO_MUTELIST = Path(__file__).resolve().parent / "mutelist-demo.yaml"


def env() -> dict:
    e = dict(os.environ)
    e.update({
        "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": UAE, "AWS_ENDPOINT_URL": f"http://127.0.0.1:{PORT}",
        "AWS_MAX_ATTEMPTS": "1", "AWS_RETRY_MODE": "standard", "NO_COLOR": "1", "COLUMNS": "160",
    })
    return e


def region_policy(regions: list[str]) -> str:
    """The kind of policy a team writes first: deny outside a list that grew over time."""
    example = json.loads((REPO / "examples" / "scp-deny-outside-uae.json").read_text(encoding="utf-8"))
    example["Statement"][0]["Condition"]["StringNotEquals"]["aws:RequestedRegion"] = regions
    return json.dumps(example)


def prowler(args: list[str], out: Path, name: str, timings: dict) -> None:
    start = time.monotonic()
    proc = subprocess.run(["prowler", "aws", *args, "--no-banner", "--no-color"],
                          env=env(), capture_output=True, text=True, timeout=1800)
    timings[name] = round(time.monotonic() - start, 1)
    (out / f"{name}.txt").write_text(proc.stdout, encoding="utf-8")
    (out / f"{name}.stderr.txt").write_text(proc.stderr, encoding="utf-8")
    # Prowler exits 3 when any check fails; that is a normal scan result.
    if proc.returncode not in (0, 3):
        print(proc.stdout[-3000:], proc.stderr[-3000:], file=sys.stderr)
        raise SystemExit(f"prowler {' '.join(args)} exited {proc.returncode}")


def scan(n: int, out: Path, timings: dict) -> None:
    folder = out / f"scan-{n}"
    folder.mkdir(parents=True, exist_ok=True)
    prowler(["--compliance", "adhics_2.0", "--config-file", str(REPO / "examples" / "prowler-config-uae.yaml"),
             "--mutelist-file", str(DEMO_MUTELIST),
             "--region", *REGIONS, "--output-formats", "csv", "json-ocsf",
             "--output-directory", str(folder), "--output-filename", f"muk-health-scan-{n}"],
            out, f"scan-{n}", timings)


class Recorder:
    """Run AWS CLI commands against the simulator and keep each command with its exact output."""

    def __init__(self, out: Path):
        self.out, self.items = out, []

    def run(self, name: str, command: str, field: str | None = None, shell: bool = False) -> str:
        cwd = self.out.parent if shell else REPO
        proc = subprocess.run(command if shell else shlex.split(command), shell=shell, cwd=cwd, env={**env(),
                              "AWS_PAGER": "", "AWS_DEFAULT_OUTPUT": "json"}, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise SystemExit(f"{command}\n{proc.stdout}\n{proc.stderr}")
        self.items.append({"id": name, "cmd": command, "out": proc.stdout.rstrip()})
        value = proc.stdout.strip()
        return json.loads(value)[field] if field else value

    def save(self) -> None:
        (self.out / "cli.json").write_text(json.dumps(self.items, indent=1), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    os.environ.update(env())

    server = ThreadedMotoServer(ip_address="127.0.0.1", port=PORT)
    server.start()
    timings: dict = {}
    steps: list[dict] = []
    try:
        org = boto3.client("organizations", region_name=UAE)
        org.create_organization(FeatureSet="ALL")
        root = org.list_roots()["Roots"][0]["Id"]
        loose = org.create_policy(Name="region-guard", Description="Allowed regions", Type="SERVICE_CONTROL_POLICY",
                                  Content=region_policy([UAE, IRELAND]))["Policy"]["PolicySummary"]["Id"]
        org.attach_policy(PolicyId=loose, TargetId=root)

        iam = boto3.client("iam", region_name=UAE)
        iam.update_account_password_policy(MinimumPasswordLength=12, RequireUppercaseCharacters=True,
                                           RequireLowercaseCharacters=True, RequireNumbers=True,
                                           RequireSymbols=True, PasswordReusePrevention=3)

        ec2 = boto3.client("ec2", region_name=UAE)
        vol = ec2.create_volume(AvailabilityZone=f"{UAE}a", Size=100, Encrypted=False,
                                TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "emr-attachments"}]}])["VolumeId"]
        snap = ec2.create_snapshot(VolumeId=vol, Description="emr-attachments nightly")["SnapshotId"]

        rds = boto3.client("rds", region_name=UAE)
        rds.create_db_instance(DBInstanceIdentifier="emr-prod", Engine="postgres", EngineVersion=PG_VERSION,
                               DBInstanceClass="db.t3.medium",
                               AllocatedStorage=50, MasterUsername="emradmin", MasterUserPassword="not-a-real-password-1",
                               StorageEncrypted=False, BackupRetentionPeriod=7)
        steps.append({"after": 0, "what": "baseline", "resources": {"policy": loose, "volume": vol, "snapshot": snap, "database": "emr-prod"}})

        # From here on every change is an AWS CLI command, recorded with its output, as a person would type it.
        cli = Recorder(out)
        cli.run("versions", 'pip show prowler adhics-compliance-prowler | grep -E "^(Name|Version|Summary):"', shell=True)
        prowler(["--list-compliance"], out, "list-compliance", timings)
        prowler(["--list-compliance-requirements", "adhics_2.0"], out, "list-requirements", timings)
        scan(1, out, timings)
        # The built-in check, on the same policy, for comparison.
        prowler(["--check", "organizations_scp_check_deny_regions", "--config-file",
                 str(REPO / "examples" / "prowler-config-uae.yaml"), "--region", *REGIONS,
                 "--output-formats", "csv", "--output-directory", str(out / "builtin"), "--output-filename", "builtin"],
                out, "builtin-region-check", timings)

        cli.run("r1_list", f'aws organizations list-policies-for-target --target-id {root} --filter SERVICE_CONTROL_POLICY'
                ' --query "Policies[].{id:Id,name:Name}"')
        cli.run("r1_show", f'aws organizations describe-policy --policy-id {loose} --query "Policy.Content" --output text')
        strict = cli.run("r1_create", 'aws organizations create-policy --name deny-outside-uae --type SERVICE_CONTROL_POLICY'
                         ' --description "Deny every region except the UAE"'
                         ' --content file://examples/scp-deny-outside-uae.json --query "Policy.PolicySummary.Id" --output text')
        cli.run("r1_attach", f"aws organizations attach-policy --policy-id {strict} --target-id {root}")
        cli.run("r1_detach", f"aws organizations detach-policy --policy-id {loose} --target-id {root}")
        cli.run("r1_check", f'aws organizations list-policies-for-target --target-id {root} --filter SERVICE_CONTROL_POLICY'
                ' --query "Policies[].{id:Id,name:Name}"')
        steps.append({"after": 1, "what": "region policy replaced", "resources": {"policy": strict}})
        scan(2, out, timings)

        # Fix 2: encryption at rest and in transit.
        cli.run("r2_volumes", 'aws ec2 describe-volumes --query "Volumes[].{id:VolumeId,encrypted:Encrypted}"')
        cli.run("r2_databases", 'aws rds describe-db-instances --query "DBInstances[].{id:DBInstanceIdentifier,encrypted:StorageEncrypted}"')
        key = cli.run("r2_key", 'aws kms create-key --description "emr data at rest" --query KeyMetadata.KeyId --output text')
        cli.run("r2_rotate", f"aws kms enable-key-rotation --key-id {key}")
        cli.run("r2_default", "aws ec2 enable-ebs-encryption-by-default")
        new_snap = cli.run("r2_copy", f"aws ec2 copy-snapshot --source-region {UAE} --source-snapshot-id {snap} --encrypted"
                           f" --kms-key-id {key} --query SnapshotId --output text")
        new_vol = cli.run("r2_volume", f"aws ec2 create-volume --availability-zone {UAE}a --snapshot-id {new_snap} --encrypted"
                          f' --kms-key-id {key} --query "{{id:VolumeId,encrypted:Encrypted}}"', field="id")
        cli.run("r2_delete_volume", f"aws ec2 delete-volume --volume-id {vol}")
        cli.run("r2_delete_snapshot", f"aws ec2 delete-snapshot --snapshot-id {snap}")
        cli.run("r2_db_snapshot", "aws rds create-db-snapshot --db-instance-identifier emr-prod"
                " --db-snapshot-identifier emr-prod-pre-encryption --query DBSnapshot.Status --output text")
        cli.run("r2_db_copy", "aws rds copy-db-snapshot --source-db-snapshot-identifier emr-prod-pre-encryption"
                f" --target-db-snapshot-identifier emr-prod-encrypted --kms-key-id {key}"
                ' --query "DBSnapshot.{id:DBSnapshotIdentifier,encrypted:Encrypted}"')
        family = f"postgres{PG_VERSION.split('.')[0]}"
        cli.run("r2_pg", f"aws rds create-db-parameter-group --db-parameter-group-name emr-postgres-tls"
                f' --db-parameter-group-family {family} --description "TLS required"'
                " --query DBParameterGroup.DBParameterGroupName --output text")
        cli.run("r2_pg_ssl", "aws rds modify-db-parameter-group --db-parameter-group-name emr-postgres-tls"
                ' --parameters "ParameterName=rds.force_ssl,ParameterValue=1,ApplyMethod=pending-reboot"')
        cli.run("r2_restore", "aws rds restore-db-instance-from-db-snapshot --db-instance-identifier emr-prod-v2"
                " --db-snapshot-identifier emr-prod-encrypted --db-instance-class db.t3.medium"
                " --db-parameter-group-name emr-postgres-tls"
                ' --query "DBInstance.{id:DBInstanceIdentifier,encrypted:StorageEncrypted}"')
        cli.run("r2_delete_db", "aws rds delete-db-instance --db-instance-identifier emr-prod --skip-final-snapshot"
                " --query DBInstance.DBInstanceStatus --output text")
        cli.run("r2_delete_db_snapshot", "aws rds delete-db-snapshot --db-snapshot-identifier emr-prod-pre-encryption"
                " --query DBSnapshot.Status --output text")
        steps.append({"after": 2, "what": "encryption at rest", "resources": {
            "key": key, "volume": new_vol, "snapshot": new_snap, "database": "emr-prod-v2",
            "parameter_group": "emr-postgres-tls", "postgres": PG_VERSION}})
        scan(3, out, timings)
        cli.run("evidence", f"ls -lh {out.name}/scan-3/compliance", shell=True)
        cli.save()
    finally:
        server.stop()

    versions = subprocess.run([sys.executable, "-m", "pip", "show", "prowler", "adhics-compliance-prowler", "moto"],
                              capture_output=True, text=True).stdout
    (out / "run.json").write_text(json.dumps({"steps": steps, "seconds": timings, "pip_show": versions,
                                              "regions": REGIONS}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
