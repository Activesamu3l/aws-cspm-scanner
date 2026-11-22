"""Run the EBS encryption check against the configured AWS account."""
import json
import os

import boto3

from src.checks.ebs_check import check_ebs_encryption


def main():
    session = boto3.Session(
        profile_name=os.getenv("CSPM_AWS_PROFILE") or None,
        region_name=os.getenv("CSPM_AWS_REGION", "eu-west-1"),
    )
    ec2 = session.client("ec2")
    account_id = session.client("sts").get_caller_identity()["Account"]
    stats = {}
    findings = check_ebs_encryption(ec2, account_id, stats)
    print(json.dumps({
        "account_id": account_id,
        "region": session.region_name,
        "volumes_scanned": stats.get("volumes_scanned", 0),
        "findings_detected": len(findings),
        "findings": findings,
    }, indent=4, default=str))


if __name__ == "__main__":
    main()
