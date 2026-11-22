from unittest.mock import Mock

from src.notifications.sns_notifier import publish_pending_alerts


FINDING = {
    "finding_id": "S3-001#arn:aws:s3:::test-bucket",
    "check_id": "S3-001",
    "resource_id": "test-bucket",
    "severity": "HIGH",
    "status": "NON_COMPLIANT",
    "notification_reason": "NEW",
    "finding": "S3 bucket has public access."
}

METADATA = {
    "account_id": "123456789012",
    "region": "eu-west-1",
    "scan_id": "test-scan-001"
}


def test_high_finding_is_published():
    sns = Mock()

    sns.publish.return_value = {
        "MessageId": "test-message-123"
    }

    result = publish_pending_alerts(
        sns,
        "arn:aws:sns:eu-west-1:123456789012:cspm-security-alerts",
        [FINDING],
        METADATA
    )

    assert len(result["published"]) == 1
    assert result["failed"] == []

    call = sns.publish.call_args.kwargs

    assert call["TopicArn"].endswith("cspm-security-alerts")
    assert "[HIGH]" in call["Subject"]

    assert "AWS CSPM SECURITY ALERT" in call["Message"]
    assert "S3 bucket has public access." in call["Message"]
    assert "SCAN DETAILS" in call["Message"]


def test_email_contains_evidence_and_remediation():
    sns = Mock()

    sns.publish.return_value = {
        "MessageId": "test-message-456"
    }

    finding = {
        **FINDING,
        "evidence": {
            "protocol": "TCP",
            "port": 22,
            "source": "0.0.0.0/0"
        },
        "remediation": (
            "Restrict SSH access to trusted IP addresses."
        ),
        "created_at": "2026-11-19T10:00:00Z",
        "updated_at": "2026-11-19T10:00:00Z",
        "notification_status": "PENDING"
    }

    publish_pending_alerts(
        sns,
        "arn:aws:sns:eu-west-1:123456789012:cspm-security-alerts",
        [finding],
        METADATA
    )

    message = sns.publish.call_args.kwargs["Message"]

    assert "EVIDENCE" in message
    assert "Protocol: TCP" in message
    assert "Port: 22" in message
    assert "Source: 0.0.0.0/0" in message

    assert "RECOMMENDED REMEDIATION" in message
    assert "Restrict SSH access to trusted IP addresses." in message

    # Internal DynamoDB metadata should not appear in the email.
    assert "created_at" not in message
    assert "updated_at" not in message
    assert "notification_status" not in message

    # The email should be readable text, not a JSON payload.
    assert not message.startswith("{")


def test_sns_failure_is_recorded_for_retry():
    sns = Mock()

    sns.publish.side_effect = Exception("SNS unavailable")

    result = publish_pending_alerts(
        sns,
        "arn:aws:sns:eu-west-1:123456789012:cspm-security-alerts",
        [FINDING],
        METADATA
    )

    assert result["published"] == []
    assert result["failed"] == [FINDING["finding_id"]]


def test_medium_finding_does_not_generate_alert():
    sns = Mock()

    finding = {
        **FINDING,
        "severity": "MEDIUM"
    }

    result = publish_pending_alerts(
        sns,
        "arn:aws:sns:eu-west-1:123456789012:cspm-security-alerts",
        [finding],
        METADATA
    )

    assert result["published"] == []
    assert result["failed"] == []

    sns.publish.assert_not_called()