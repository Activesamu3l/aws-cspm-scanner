from unittest.mock import Mock

from src.checks.rds_check import check_rds_encryption


ACCOUNT_ID = "123456789012"
REGION = "eu-west-1"


def create_rds_client(pages):
    """Create a mocked RDS client with paginated responses."""

    rds = Mock()
    rds.meta.region_name = REGION

    paginator = Mock()
    paginator.paginate.return_value = pages

    rds.get_paginator.return_value = paginator

    return rds


def test_no_database_instances_returns_no_findings():
    rds = create_rds_client([
        {"DBInstances": []}
    ])

    stats = {}

    findings = check_rds_encryption(
        rds,
        ACCOUNT_ID,
        stats
    )

    assert findings == []
    assert stats["db_instances_scanned"] == 0


def test_encrypted_database_is_not_flagged():
    rds = create_rds_client([
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "encrypted-db",
                    "DBInstanceArn": (
                        "arn:aws:rds:eu-west-1:123456789012:"
                        "db:encrypted-db"
                    ),
                    "StorageEncrypted": True,
                    "Engine": "mysql",
                    "DBInstanceClass": "db.t3.micro",
                    "DBInstanceStatus": "available"
                }
            ]
        }
    ])

    findings = check_rds_encryption(
        rds,
        ACCOUNT_ID
    )

    assert findings == []


def test_unencrypted_database_generates_high_finding():
    rds = create_rds_client([
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "unencrypted-db",
                    "DBInstanceArn": (
                        "arn:aws:rds:eu-west-1:123456789012:"
                        "db:unencrypted-db"
                    ),
                    "StorageEncrypted": False,
                    "Engine": "mysql",
                    "DBInstanceClass": "db.t3.micro",
                    "DBInstanceStatus": "available"
                }
            ]
        }
    ])

    stats = {}

    findings = check_rds_encryption(
        rds,
        ACCOUNT_ID,
        stats
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding["check_id"] == "RDS-001"
    assert finding["resource_id"] == "unencrypted-db"
    assert finding["resource_type"] == "AWS::RDS::DBInstance"
    assert finding["severity"] == "HIGH"
    assert finding["status"] == "NON_COMPLIANT"

    assert "StorageEncrypted: False" in finding["evidence"]

    assert "snapshot" in finding["remediation"].lower()

    assert stats["db_instances_scanned"] == 1


def test_rds_check_supports_pagination():
    rds = create_rds_client([
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "encrypted-db",
                    "StorageEncrypted": True
                }
            ]
        },
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "unencrypted-db",
                    "StorageEncrypted": False,
                    "Engine": "postgres",
                    "DBInstanceClass": "db.t3.micro",
                    "DBInstanceStatus": "available"
                }
            ]
        }
    ])

    stats = {}

    findings = check_rds_encryption(
        rds,
        ACCOUNT_ID,
        stats
    )

    assert len(findings) == 1
    assert findings[0]["resource_id"] == "unencrypted-db"
    assert stats["db_instances_scanned"] == 2

    rds.get_paginator.assert_called_once_with(
        "describe_db_instances"
    )