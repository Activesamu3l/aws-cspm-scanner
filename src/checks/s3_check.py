from datetime import datetime, timezone

from botocore.exceptions import ClientError


# S3 predefined public ACL groups
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": (
        "AuthenticatedUsers"
    ),
}

MISSING_POLICY = "NoSuchBucketPolicy"
MISSING_BLOCK_CONFIG = "NoSuchPublicAccessBlockConfiguration"


def _error_code(error):
    """Extract the AWS error code from a ClientError."""
    return error.response.get("Error", {}).get("Code", "")


def _get_bucket_policy_status(
    s3_client,
    bucket_name,
    account_id
):
    """Check whether the bucket policy is classified as public."""

    try:
        response = s3_client.get_bucket_policy_status(
            Bucket=bucket_name,
            ExpectedBucketOwner=account_id
        )

        return response.get("PolicyStatus", {}).get(
            "IsPublic", False
        )

    except ClientError as error:
        if _error_code(error) == MISSING_POLICY:
            return False

        raise


def _get_block_configuration(client_call, **kwargs):
    """
    Retrieve Block Public Access configuration.

    A missing configuration is treated as all settings
    disabled. Other AWS errors are propagated.
    """

    try:
        response = client_call(**kwargs)

        return response.get(
            "PublicAccessBlockConfiguration", {}
        )

    except ClientError as error:
        if _error_code(error) == MISSING_BLOCK_CONFIG:
            return {}

        raise


def _get_public_acl_groups(s3_client, bucket_name, account_id):
    """Identify public groups granted access through bucket ACLs."""

    response = s3_client.get_bucket_acl(
        Bucket=bucket_name,
        ExpectedBucketOwner=account_id
    )

    public_groups = []

    for grant in response.get("Grants", []):
        grantee = grant.get("Grantee", {})

        if grantee.get("Type") != "Group":
            continue

        uri = grantee.get("URI")

        if uri in PUBLIC_GROUPS:
            public_groups.append(PUBLIC_GROUPS[uri])

    return sorted(set(public_groups))


def check_s3_public_access(
    s3_client,
    s3control_client,
    account_id
):
    """
    Scan account-owned S3 buckets for public exposure
    through bucket policies and bucket ACLs.

    Effective account-level and bucket-level Block Public
    Access settings are considered.

    Returns a list of standardized security findings.
    """

    findings = []

    # Retrieve account-level Block Public Access settings.
    account_block = _get_block_configuration(
        s3control_client.get_public_access_block,
        AccountId=account_id
    )

    # Discover buckets in the account.
    response = s3_client.list_buckets()

    for bucket in response.get("Buckets", []):
        bucket_name = bucket["Name"]

        # Retrieve bucket-level Block Public Access settings.
        bucket_block = _get_block_configuration(
            s3_client.get_public_access_block,
            Bucket=bucket_name,
            ExpectedBucketOwner=account_id
        )

        # S3 uses the most restrictive combination.
        effective_ignore_acls = (
            account_block.get("IgnorePublicAcls", False)
            or bucket_block.get("IgnorePublicAcls", False)
        )

        effective_restrict_policies = (
            account_block.get("RestrictPublicBuckets", False)
            or bucket_block.get("RestrictPublicBuckets", False)
        )

        # Check bucket policy.
        policy_is_public = _get_bucket_policy_status(
            s3_client,
            bucket_name,
            account_id
        )

        # Check bucket ACL.
        public_acl_groups = _get_public_acl_groups(
            s3_client,
            bucket_name,
            account_id
        )

        # Evaluate whether public settings are effectively blocked.
        active_public_acl_groups = (
            [] if effective_ignore_acls else public_acl_groups
        )

        active_public_policy = (
            policy_is_public and not effective_restrict_policies
        )

        # No effective exposure detected.
        if not active_public_policy and not active_public_acl_groups:
            continue

        evidence = []

        if active_public_policy:
            evidence.append(
                "Bucket policy is classified as public and "
                "RestrictPublicBuckets is not enabled."
            )

        if "AllUsers" in active_public_acl_groups:
            evidence.append(
                "Bucket ACL grants access to the AllUsers group."
            )

        if "AuthenticatedUsers" in active_public_acl_groups:
            evidence.append(
                "Bucket ACL grants access to the "
                "AuthenticatedUsers group."
            )

        # Assign severity according to exposure type.
        if active_public_policy or "AllUsers" in active_public_acl_groups:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        timestamp = datetime.now(timezone.utc).isoformat()

        findings.append({
            "finding_id": f"S3-001#arn:aws:s3:::{bucket_name}",
            "check_id": "S3-001",
            "resource_id": bucket_name,
            "resource_arn": f"arn:aws:s3:::{bucket_name}",
            "resource_type": "AWS::S3::Bucket",
            "severity": severity,
            "status": "NON_COMPLIANT",
            "finding": "S3 bucket has an effectively public access configuration.",
            "evidence": evidence,
            "remediation": (
                "Review and remove unintended public bucket policies "
                "or ACL grants. Enable appropriate S3 Block Public "
                "Access settings at bucket and account level."
            ),
            "detected_at": timestamp
        })

    return findings
