from datetime import datetime, timezone

from botocore.exceptions import ClientError


def _to_iso(value):
    """Convert datetime values into strings suitable for JSON/DynamoDB."""
    return value.isoformat() if value else None


def _has_mfa_device(iam_client, username):
    """Return True if the IAM user has at least one assigned MFA device."""
    marker = None

    while True:
        params = {
            "UserName": username,
            "MaxItems": 100,
        }

        if marker:
            params["Marker"] = marker

        response = iam_client.list_mfa_devices(**params)

        if response.get("MFADevices"):
            return True

        if not response.get("IsTruncated"):
            return False

        marker = response.get("Marker")


def check_iam_user_mfa(iam_client, account_id):
    """
    Find IAM users who have console passwords but no assigned MFA device.

    Returns:
        tuple: (findings, users_scanned)
    """
    findings = []
    users_scanned = 0
    marker = None

    while True:
        params = {"MaxItems": 100}

        if marker:
            params["Marker"] = marker

        response = iam_client.list_users(**params)

        for user in response.get("Users", []):
            users_scanned += 1
            username = user["UserName"]

            # Only assess users who have an IAM console login profile.
            try:
                iam_client.get_login_profile(UserName=username)

            except ClientError as error:
                error_code = error.response.get("Error", {}).get("Code")

                # No login profile means this user has no console password.
                if error_code == "NoSuchEntity":
                    continue

                # Do not silently ignore permission or service errors.
                raise

            if _has_mfa_device(iam_client, username):
                continue

            detected_at = datetime.now(timezone.utc).isoformat()

            findings.append({
                "finding_id": f"IAM-001#{user['Arn']}",
                "check_id": "IAM-001",
                "control_id": "IAM-001",
                "title": "IAM user without MFA",
                "finding": (
                    "IAM user has console access but no assigned MFA device."
                ),
                "severity": "HIGH",
                "status": "NON_COMPLIANT",
                "resource_type": "AWS::IAM::User",
                "resource_id": username,
                "resource_name": username,
                "resource_arn": user["Arn"],
                "account_id": account_id,
                "region": "global",
                "evidence": {
                    "username": username,
                    "user_id": user.get("UserId"),
                    "console_access": True,
                    "mfa_devices_found": 0,
                    "created_at": _to_iso(user.get("CreateDate")),
                    "password_last_used": _to_iso(
                        user.get("PasswordLastUsed")
                    ),
                    "observation": (
                        "The IAM user has a console login profile but "
                        "no MFA device is assigned."
                    ),
                },
                "remediation": (
                    "Assign an MFA device to this IAM user. Prefer a "
                    "phishing-resistant option where supported, and "
                    "require MFA for console access. Review whether the "
                    "user still requires permanent IAM credentials."
                ),
                "detected_at": detected_at,
            })

        if not response.get("IsTruncated"):
            break

        marker = response.get("Marker")

    return findings, users_scanned