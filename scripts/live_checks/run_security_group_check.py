"""Run the Security Group exposure check against the configured AWS account."""
import json
import os

import boto3

from src.checks.security_group_check import check_security_group_exposure


def main():
    session = boto3.Session(
        profile_name=os.getenv("CSPM_AWS_PROFILE") or None,
        region_name=os.getenv("CSPM_AWS_REGION", "eu-west-1"),
    )
    sts = session.client("sts")
    ec2 = session.client("ec2")
    account_id = sts.get_caller_identity()["Account"]
    stats = {}
    findings = check_security_group_exposure(ec2, account_id, stats)
    print(json.dumps({
        "account_id": account_id,
        "region": session.region_name,
        "security_groups_scanned": stats.get("security_groups_scanned", 0),
        "findings_detected": len(findings),
        "findings": findings,
    }, indent=4, default=str))


if __name__ == "__main__":
    main()
