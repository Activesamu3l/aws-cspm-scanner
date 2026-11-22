from datetime import datetime, timezone


def check_rds_encryption(rds_client, account_id, scan_stats=None):
    """
    Identify RDS DB instances that do not have
    storage encryption enabled.

    Returns standardized CSPM security findings.
    """

    findings = []

    if scan_stats is not None:
        scan_stats["db_instances_scanned"] = 0

    region = rds_client.meta.region_name

    paginator = rds_client.get_paginator(
        "describe_db_instances"
    )

    # Paginate through all RDS database instances.
    for page in paginator.paginate():

        for db_instance in page.get("DBInstances", []):

            if scan_stats is not None:
                scan_stats["db_instances_scanned"] += 1

            # Only flag instances explicitly reported as unencrypted.
            if db_instance.get("StorageEncrypted") is not False:
                continue

            db_identifier = db_instance["DBInstanceIdentifier"]

            db_arn = db_instance.get("DBInstanceArn") or (
                f"arn:aws:rds:{region}:"
                f"{account_id}:db:{db_identifier}"
            )

            evidence = [
                "StorageEncrypted: False",
                f"Database engine: {db_instance.get('Engine', 'Unknown')}",
                (
                    "Database instance class: "
                    f"{db_instance.get('DBInstanceClass', 'Unknown')}"
                ),
                (
                    "Database status: "
                    f"{db_instance.get('DBInstanceStatus', 'Unknown')}"
                )
            ]

            findings.append({
                "finding_id": f"RDS-001#{db_arn}",
                "check_id": "RDS-001",
                "resource_id": db_identifier,
                "resource_arn": db_arn,
                "resource_type": "AWS::RDS::DBInstance",
                "resource_name": db_identifier,
                "severity": "HIGH",
                "status": "NON_COMPLIANT",
                "finding": (
                    "RDS database instance does not have "
                    "storage encryption enabled."
                ),
                "evidence": evidence,
                "remediation": (
                    "RDS storage encryption cannot be enabled in place "
                    "on an existing unencrypted database instance. "
                    "Create a DB snapshot, copy the snapshot with "
                    "encryption enabled using an AWS KMS key, and "
                    "restore it as a new encrypted DB instance. "
                    "Validate the replacement and migrate workloads "
                    "before retiring the original instance."
                ),
                "detected_at": datetime.now(
                    timezone.utc
                ).isoformat()
            })

    return findings