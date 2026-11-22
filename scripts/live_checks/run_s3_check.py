"""Run the S3 public-access check against the configured AWS account."""
import json
import os

import boto3

from src.checks.s3_check import check_s3_public_access


def main():
    session = boto3.Session(
        profile_name=os.getenv("CSPM_AWS_PROFILE") or None,
        region_name=os.getenv("CSPM_AWS_REGION", "eu-west-1"),
    )
    sts = session.client("sts")
    s3 = session.client("s3")
    s3control = session.client("s3control")
    account_id = sts.get_caller_identity()["Account"]
    buckets = s3.list_buckets().get("Buckets", [])
    findings = check_s3_public_access(s3, s3control, account_id)
    print(json.dumps({
        "account_id": account_id,
        "region": session.region_name,
        "buckets_scanned": len(buckets),
        "findings_detected": len(findings),
        "findings": findings,
    }, indent=4, default=str))


if __name__ == "__main__":
    main()
