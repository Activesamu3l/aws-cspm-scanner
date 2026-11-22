from unittest.mock import Mock

from src.checks.ebs_check import check_ebs_encryption


ACCOUNT_ID = "123456789012"
REGION = "eu-west-1"


def create_ec2_client(pages):
    """Create a mocked EC2 client with paginated responses."""

    ec2 = Mock()
    ec2.meta.region_name = REGION

    paginator = Mock()
    paginator.paginate.return_value = pages

    ec2.get_paginator.return_value = paginator

    return ec2


def test_no_volumes_returns_no_findings():
    ec2 = create_ec2_client([
        {"Volumes": []}
    ])

    stats = {}

    findings = check_ebs_encryption(
        ec2,
        ACCOUNT_ID,
        stats
    )

    assert findings == []
    assert stats["volumes_scanned"] == 0


def test_encrypted_volume_is_not_flagged():
    ec2 = create_ec2_client([
        {
            "Volumes": [
                {
                    "VolumeId": "vol-encrypted",
                    "Encrypted": True,
                    "Size": 20,
                    "VolumeType": "gp3",
                    "State": "in-use"
                }
            ]
        }
    ])

    findings = check_ebs_encryption(
        ec2,
        ACCOUNT_ID
    )

    assert findings == []


def test_unencrypted_volume_generates_high_finding():
    ec2 = create_ec2_client([
        {
            "Volumes": [
                {
                    "VolumeId": "vol-unencrypted",
                    "Encrypted": False,
                    "Size": 30,
                    "VolumeType": "gp3",
                    "State": "in-use",
                    "AvailabilityZone": "eu-west-1a",
                    "Tags": [
                        {
                            "Key": "Name",
                            "Value": "test-volume"
                        }
                    ],
                    "Attachments": [
                        {
                            "InstanceId": "i-0123456789abcdef0",
                            "Device": "/dev/xvda",
                            "State": "attached"
                        }
                    ]
                }
            ]
        }
    ])

    stats = {}

    findings = check_ebs_encryption(
        ec2,
        ACCOUNT_ID,
        stats
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding["finding_id"] == "EBS-001#vol-unencrypted"
    assert finding["check_id"] == "EBS-001"
    assert finding["resource_id"] == "vol-unencrypted"
    assert finding["resource_name"] == "test-volume"
    assert finding["resource_type"] == "AWS::EC2::Volume"
    assert finding["severity"] == "HIGH"
    assert finding["status"] == "NON_COMPLIANT"

    assert finding["resource_arn"] == (
        "arn:aws:ec2:eu-west-1:123456789012:"
        "volume/vol-unencrypted"
    )

    assert "Encrypted: False" in finding["evidence"]
    assert "Volume size: 30 GiB" in finding["evidence"]
    assert "Volume type: gp3" in finding["evidence"]

    assert "snapshot" in finding["remediation"].lower()

    assert stats["volumes_scanned"] == 1


def test_ebs_check_supports_pagination():
    ec2 = create_ec2_client([
        {
            "Volumes": [
                {
                    "VolumeId": "vol-encrypted",
                    "Encrypted": True
                }
            ]
        },
        {
            "Volumes": [
                {
                    "VolumeId": "vol-unencrypted",
                    "Encrypted": False,
                    "Size": 20,
                    "VolumeType": "gp3",
                    "State": "available",
                    "AvailabilityZone": "eu-west-1a"
                }
            ]
        }
    ])

    stats = {}

    findings = check_ebs_encryption(
        ec2,
        ACCOUNT_ID,
        stats
    )

    assert len(findings) == 1
    assert findings[0]["resource_id"] == "vol-unencrypted"
    assert stats["volumes_scanned"] == 2

    ec2.get_paginator.assert_called_once_with(
        "describe_volumes"
    )


def test_unattached_unencrypted_volume_is_flagged():
    ec2 = create_ec2_client([
        {
            "Volumes": [
                {
                    "VolumeId": "vol-unattached",
                    "Encrypted": False,
                    "Size": 10,
                    "VolumeType": "gp3",
                    "State": "available",
                    "AvailabilityZone": "eu-west-1a",
                    "Attachments": []
                }
            ]
        }
    ])

    findings = check_ebs_encryption(
        ec2,
        ACCOUNT_ID
    )

    assert len(findings) == 1

    assert (
        "Volume is not attached to an instance."
        in findings[0]["evidence"]
    )
