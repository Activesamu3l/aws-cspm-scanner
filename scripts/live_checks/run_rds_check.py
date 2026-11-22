"""Run the RDS encryption check against the configured AWS account."""
import json
import os

import boto3

from src.checks.rds_check import check_rds_encryption


def main():
    session = boto3.Session(
        profile_name=os.getenv("CSPM_AWS_PROFILE") or None,
        region_name=os.getenv("CSPM_AWS_REGION", "eu-west-1"),
    )
    rds = session.client("rds")
    account_id = session.client("sts").get_caller_identity()["Account"]
    stats = {}
    findings = check_rds_encryption(rds, account_id, stats)
    print(json.dumps({
        "account_id": account_id,
        "region": session.region_name,
        "db_instances_scanned": stats.get("db_instances_scanned", 0),
        "findings_detected": len(findings),
        "findings": findings,
    }, indent=4, default=str))


if __name__ == "__main__":
    main()
