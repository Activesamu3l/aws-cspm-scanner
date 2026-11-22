import pytest
from unittest.mock import Mock

from botocore.exceptions import ClientError

from src.checks.s3_check import check_s3_public_access


ACCOUNT_ID = "123456789012"
BUCKET_NAME = "test-cspm-bucket"

ALL_USERS_URI = (
    "http://acs.amazonaws.com/groups/global/AllUsers"
)

AUTHENTICATED_USERS_URI = (
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)


def aws_error(code):
    return ClientError(
        {
            "Error": {
                "Code": code,
                "Message": "Mock AWS error"
            }
        },
        "MockOperation"
    )


def make_clients(
    policy_public=False,
    acl_grants=None,
    bucket_block=None,
    account_block=None
):
    s3 = Mock()
    s3control = Mock()

    s3.list_buckets.return_value = {
        "Buckets": [{"Name": BUCKET_NAME}]
    }

    s3.get_bucket_policy_status.return_value = {
        "PolicyStatus": {"IsPublic": policy_public}
    }

    s3.get_bucket_acl.return_value = {
        "Grants": acl_grants or []
    }

    s3.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": bucket_block or {}
    }

    s3control.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": account_block or {}
    }

    return s3, s3control


def test_private_bucket_returns_no_findings():
    s3, s3control = make_clients()

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert findings == []


def test_public_bucket_policy_generates_high_finding():
    s3, s3control = make_clients(policy_public=True)

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["check_id"] == "S3-001"
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["status"] == "NON_COMPLIANT"


def test_account_restriction_blocks_public_policy():
    s3, s3control = make_clients(
        policy_public=True,
        account_block={"RestrictPublicBuckets": True}
    )

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert findings == []


def test_public_all_users_acl_generates_high_finding():
    s3, s3control = make_clients(
        acl_grants=[
            {
                "Grantee": {
                    "Type": "Group",
                    "URI": ALL_USERS_URI
                },
                "Permission": "READ"
            }
        ]
    )

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_ignored_public_acl_does_not_generate_finding():
    s3, s3control = make_clients(
        acl_grants=[
            {
                "Grantee": {
                    "Type": "Group",
                    "URI": ALL_USERS_URI
                },
                "Permission": "READ"
            }
        ],
        bucket_block={"IgnorePublicAcls": True}
    )

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert findings == []


def test_authenticated_users_acl_generates_medium_finding():
    s3, s3control = make_clients(
        acl_grants=[
            {
                "Grantee": {
                    "Type": "Group",
                    "URI": AUTHENTICATED_USERS_URI
                },
                "Permission": "READ"
            }
        ]
    )

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"


def test_missing_bucket_policy_is_not_a_scanner_failure():
    s3, s3control = make_clients()

    s3.get_bucket_policy_status.side_effect = aws_error(
        "NoSuchBucketPolicy"
    )

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert findings == []


def test_missing_block_configurations_are_treated_as_unconfigured():
    s3, s3control = make_clients(policy_public=True)

    s3.get_public_access_block.side_effect = aws_error(
        "NoSuchPublicAccessBlockConfiguration"
    )

    s3control.get_public_access_block.side_effect = aws_error(
        "NoSuchPublicAccessBlockConfiguration"
    )

    findings = check_s3_public_access(
        s3, s3control, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_access_denied_is_not_silently_ignored():
    s3, s3control = make_clients()

    s3.get_bucket_policy_status.side_effect = aws_error(
        "AccessDenied"
    )

    with pytest.raises(ClientError):
        check_s3_public_access(
            s3, s3control, ACCOUNT_ID
        )