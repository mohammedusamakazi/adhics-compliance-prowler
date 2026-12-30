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
             "--mutelist-file", str(REPO / "examples" / "mutelist-outside-uae.yaml"),
             "--region", *REGIONS, "--output-formats", "csv", "json-ocsf",
             "--output-directory", str(folder), "--output-filename", f"muk-health-scan-{n}"],
            out, f"scan-{n}", timings)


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
        # Use the newest PostgreSQL version the simulated region offers, as a real team would.
        offered = [v["EngineVersion"] for v in rds.describe_db_engine_versions(Engine="postgres")["DBEngineVersions"]]
        pg_version = max(offered, key=lambda v: [int(x) for x in v.split(".") if x.isdigit()])
        family = f"postgres{pg_version.split('.')[0]}"
        rds.create_db_instance(DBInstanceIdentifier="emr-prod", Engine="postgres", EngineVersion=pg_version,
                               DBInstanceClass="db.t3.medium",
                               AllocatedStorage=50, MasterUsername="emradmin", MasterUserPassword="not-a-real-password-1",
                               StorageEncrypted=False, BackupRetentionPeriod=7)
        steps.append({"after": 0, "what": "baseline", "resources": {"policy": loose, "volume": vol, "snapshot": snap, "database": "emr-prod"}})

        prowler(["--list-compliance"], out, "list-compliance", timings)
        prowler(["--list-compliance-requirements", "adhics_2.0"], out, "list-requirements", timings)
        scan(1, out, timings)
        # The built-in check, on the same policy, for comparison.
        prowler(["--check", "organizations_scp_check_deny_regions", "--config-file",
                 str(REPO / "examples" / "prowler-config-uae.yaml"), "--region", *REGIONS,
                 "--output-formats", "csv", "--output-directory", str(out / "builtin"), "--output-filename", "builtin"],
                out, "builtin-region-check", timings)

        # Fix 1: the region policy from the repository, attached to the root in place of the loose one.
        strict = org.create_policy(Name="deny-outside-uae", Description="Deny every region except the UAE",
                                   Type="SERVICE_CONTROL_POLICY",
                                   Content=(REPO / "examples" / "scp-deny-outside-uae.json").read_text(encoding="utf-8")
                                   )["Policy"]["PolicySummary"]["Id"]
        org.attach_policy(PolicyId=strict, TargetId=root)
        org.detach_policy(PolicyId=loose, TargetId=root)
        org.delete_policy(PolicyId=loose)
        steps.append({"after": 1, "what": "region policy replaced", "resources": {"policy": strict}})
        scan(2, out, timings)

        # Fix 2: encryption at rest.
        kms = boto3.client("kms", region_name=UAE)
        key = kms.create_key(Description="emr data at rest")["KeyMetadata"]["Arn"]
        kms.enable_key_rotation(KeyId=key)
        ec2.enable_ebs_encryption_by_default()
        new_snap = ec2.copy_snapshot(SourceSnapshotId=snap, SourceRegion=UAE, Encrypted=True, KmsKeyId=key,
                                     Description="emr-attachments nightly (encrypted)")["SnapshotId"]
        new_vol = ec2.create_volume(AvailabilityZone=f"{UAE}a", SnapshotId=new_snap, Encrypted=True, KmsKeyId=key,
                                    TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "emr-attachments"}]}])["VolumeId"]
        ec2.delete_volume(VolumeId=vol)
        ec2.delete_snapshot(SnapshotId=snap)
        rds.create_db_snapshot(DBInstanceIdentifier="emr-prod", DBSnapshotIdentifier="emr-prod-pre-encryption")
        rds.copy_db_snapshot(SourceDBSnapshotIdentifier="emr-prod-pre-encryption",
                             TargetDBSnapshotIdentifier="emr-prod-encrypted", KmsKeyId=key)
        # The restored database also gets a parameter group that refuses connections without TLS.
        rds.create_db_parameter_group(DBParameterGroupName="emr-postgres-tls", DBParameterGroupFamily=family,
                                      Description="emr: TLS required")
        rds.modify_db_parameter_group(DBParameterGroupName="emr-postgres-tls", Parameters=[
            {"ParameterName": "rds.force_ssl", "ParameterValue": "1", "ApplyMethod": "pending-reboot"}])
        rds.restore_db_instance_from_db_snapshot(DBInstanceIdentifier="emr-prod-v2",
                                                 DBSnapshotIdentifier="emr-prod-encrypted",
                                                 DBInstanceClass="db.t3.medium",
                                                 DBParameterGroupName="emr-postgres-tls")
        rds.delete_db_instance(DBInstanceIdentifier="emr-prod", SkipFinalSnapshot=True)
        rds.delete_db_snapshot(DBSnapshotIdentifier="emr-prod-pre-encryption")
        steps.append({"after": 2, "what": "encryption at rest", "resources": {
            "key": key, "volume": new_vol, "snapshot": new_snap, "database": "emr-prod-v2",
            "parameter_group": "emr-postgres-tls", "postgres": pg_version}})
        scan(3, out, timings)
    finally:
        server.stop()

    versions = subprocess.run([sys.executable, "-m", "pip", "show", "prowler", "adhics-compliance-prowler", "moto"],
                              capture_output=True, text=True).stdout
    (out / "run.json").write_text(json.dumps({"steps": steps, "seconds": timings, "pip_show": versions,
                                              "regions": REGIONS}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
