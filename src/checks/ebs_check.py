from datetime import datetime, timezone


def _get_volume_name(tags):
    """Extract the Name tag from an EBS volume."""

    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "Unknown")

    return "Unknown"


def check_ebs_encryption(
    ec2_client,
    account_id,
    scan_stats=None
):
    """
    Identify EBS volumes that do not have encryption enabled.

    Returns standardized CSPM security findings.
    """

    findings = []

    if scan_stats is not None:
        scan_stats["volumes_scanned"] = 0

    region = ec2_client.meta.region_name

    paginator = ec2_client.get_paginator(
        "describe_volumes"
    )

    # Paginate through all EBS volumes.
    for page in paginator.paginate():

        for volume in page.get("Volumes", []):

            if scan_stats is not None:
                scan_stats["volumes_scanned"] += 1

            # Only flag volumes explicitly reported as unencrypted.
            if volume.get("Encrypted") is not False:
                continue

            volume_id = volume["VolumeId"]

            volume_arn = (
                f"arn:aws:ec2:{region}:"
                f"{account_id}:volume/{volume_id}"
            )

            volume_name = _get_volume_name(
                volume.get("Tags", [])
            )

            attachments = volume.get("Attachments", [])

            evidence = [
                "Encrypted: False",
                f"Volume size: {volume.get('Size', 'Unknown')} GiB",
                f"Volume type: {volume.get('VolumeType', 'Unknown')}",
                f"Volume state: {volume.get('State', 'Unknown')}",
                (
                    "Availability Zone: "
                    f"{volume.get('AvailabilityZone', 'Unknown')}"
                )
            ]

            if attachments:
                for attachment in attachments:
                    evidence.extend([
                        (
                            "Attached instance: "
                            f"{attachment.get('InstanceId', 'Unknown')}"
                        ),
                        (
                            "Device: "
                            f"{attachment.get('Device', 'Unknown')}"
                        ),
                        (
                            "Attachment state: "
                            f"{attachment.get('State', 'Unknown')}"
                        )
                    ])
            else:
                evidence.append("Volume is not attached to an instance.")

            findings.append({
                "finding_id": f"EBS-001#{volume_id}",
                "check_id": "EBS-001",
                "resource_id": volume_id,
                "resource_arn": volume_arn,
                "resource_type": "AWS::EC2::Volume",
                "resource_name": volume_name,
                "severity": "HIGH",
                "status": "NON_COMPLIANT",
                "finding": (
                    "EBS volume does not have encryption enabled "
                    "for data at rest."
                ),
                "evidence": evidence,
                "remediation": (
                    "Create a snapshot of the unencrypted volume, "
                    "copy the snapshot with encryption enabled "
                    "using an appropriate AWS KMS key, and create "
                    "a new encrypted EBS volume from the encrypted "
                    "snapshot. Plan the migration and replacement "
                    "of the original volume carefully to avoid "
                    "data loss or application downtime."
                ),
                "detected_at": datetime.now(
                    timezone.utc
                ).isoformat()
            })

    return findings
