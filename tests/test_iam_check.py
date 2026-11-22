from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from src.checks.iam_check import check_iam_user_mfa
from src.storage.dynamodb_store import persist_scan


ACCOUNT_ID = "123456789012"

TEST_USER = {
    "UserName": "test-console-user",
    "UserId": "AIDAEXAMPLEUSER",
    "Arn": "arn:aws:iam::123456789012:user/test-console-user",
    "CreateDate": datetime(2026, 1, 1, tzinfo=timezone.utc),
}


def make_iam_client():
    return MagicMock()


def test_no_iam_users():
    iam = make_iam_client()
    iam.list_users.return_value = {
        "Users": [],
        "IsTruncated": False,
    }

    findings, users_scanned = check_iam_user_mfa(iam, ACCOUNT_ID)

    assert findings == []
    assert users_scanned == 0


def test_console_user_without_mfa_generates_finding():
    iam = make_iam_client()
    iam.list_users.return_value = {
        "Users": [TEST_USER],
        "IsTruncated": False,
    }
    iam.get_login_profile.return_value = {}
    iam.list_mfa_devices.return_value = {
        "MFADevices": [],
        "IsTruncated": False,
    }

    findings, users_scanned = check_iam_user_mfa(iam, ACCOUNT_ID)

    assert users_scanned == 1
    assert len(findings) == 1

    finding = findings[0]

    assert finding["finding_id"] == f"IAM-001#{TEST_USER['Arn']}"
    assert finding["check_id"] == "IAM-001"
    assert finding["control_id"] == "IAM-001"
    assert finding["finding"]
    assert finding["detected_at"]
    assert finding["severity"] == "HIGH"
    assert finding["status"] == "NON_COMPLIANT"
    assert finding["resource_id"] == "test-console-user"
    assert finding["resource_type"] == "AWS::IAM::User"
    assert finding["evidence"]["mfa_devices_found"] == 0


def test_console_user_with_mfa_is_not_flagged():
    iam = make_iam_client()
    iam.list_users.return_value = {
        "Users": [TEST_USER],
        "IsTruncated": False,
    }
    iam.get_login_profile.return_value = {}
    iam.list_mfa_devices.return_value = {
        "MFADevices": [
            {"SerialNumber": "arn:aws:iam::123456789012:mfa/test-device"}
        ],
        "IsTruncated": False,
    }

    findings, users_scanned = check_iam_user_mfa(iam, ACCOUNT_ID)

    assert users_scanned == 1
    assert findings == []


def test_user_without_console_login_profile_is_skipped():
    iam = make_iam_client()
    iam.list_users.return_value = {
        "Users": [TEST_USER],
        "IsTruncated": False,
    }
    iam.get_login_profile.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchEntity",
                "Message": "Login profile not found",
            }
        },
        "GetLoginProfile",
    )

    findings, users_scanned = check_iam_user_mfa(iam, ACCOUNT_ID)

    assert users_scanned == 1
    assert findings == []
    iam.list_mfa_devices.assert_not_called()


def test_user_pagination():
    second_user = {
        **TEST_USER,
        "UserName": "second-console-user",
        "Arn": "arn:aws:iam::123456789012:user/second-console-user",
    }

    iam = make_iam_client()
    iam.list_users.side_effect = [
        {
            "Users": [TEST_USER],
            "IsTruncated": True,
            "Marker": "next-page-marker",
        },
        {
            "Users": [second_user],
            "IsTruncated": False,
        },
    ]
    iam.get_login_profile.return_value = {}
    iam.list_mfa_devices.return_value = {
        "MFADevices": [],
        "IsTruncated": False,
    }

    findings, users_scanned = check_iam_user_mfa(iam, ACCOUNT_ID)

    assert users_scanned == 2
    assert len(findings) == 2

    second_call = iam.list_users.call_args_list[1]
    assert second_call.kwargs["Marker"] == "next-page-marker"


def test_unexpected_iam_error_is_not_silently_ignored():
    iam = make_iam_client()
    iam.list_users.return_value = {
        "Users": [TEST_USER],
        "IsTruncated": False,
    }
    iam.get_login_profile.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Not authorised",
            }
        },
        "GetLoginProfile",
    )

    with pytest.raises(ClientError):
        check_iam_user_mfa(iam, ACCOUNT_ID)


def test_iam_finding_is_accepted_by_dynamodb_persistence():
    iam = make_iam_client()
    iam.list_users.return_value = {
        "Users": [TEST_USER],
        "IsTruncated": False,
    }
    iam.get_login_profile.return_value = {}
    iam.list_mfa_devices.return_value = {
        "MFADevices": [],
        "IsTruncated": False,
    }
    findings, _ = check_iam_user_mfa(iam, ACCOUNT_ID)

    findings_table = MagicMock()
    history_table = MagicMock()
    findings_table.get_item.return_value = {}
    findings_table.scan.return_value = {"Items": []}

    metadata = {
        "account_id": ACCOUNT_ID,
        "region": "eu-west-1",
        "scan_id": "iam-contract-test",
        "scan_status": "COMPLETED",
        "checks_run": ["IAM-001"],
        "buckets_scanned": 0,
        "scan_started_at": "2026-11-21T00:00:00+00:00",
        "scan_completed_at": "2026-11-21T00:00:05+00:00",
    }

    result = persist_scan(
        findings_table,
        history_table,
        findings,
        metadata,
    )

    assert result["findings_persisted"] == 1
    saved = findings_table.put_item.call_args.kwargs["Item"]
    assert saved["check_id"] == "IAM-001"
    assert saved["finding_id"] == findings[0]["finding_id"]
