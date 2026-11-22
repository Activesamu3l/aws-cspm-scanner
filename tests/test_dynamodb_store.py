from unittest.mock import Mock

import pytest

from src.storage.dynamodb_store import (persist_scan, get_pending_notifications, mark_notification_sent)

S3_FINDING = {
    "finding_id": "S3-001#arn:aws:s3:::test-bucket",
    "check_id": "S3-001",
    "resource_id": "test-bucket",
    "resource_type": "AWS::S3::Bucket",
    "severity": "HIGH",
    "status": "NON_COMPLIANT",
    "finding": "S3 bucket has an effectively public access configuration.",
    "evidence": ["Public bucket policy detected."],
    "detected_at": "2026-11-16T01:00:00+00:00"
}


def make_metadata(findings_count=1, checks_run=None):
    return {
        "account_id": "123456789012",
        "region": "eu-west-1",
        "scan_id": "test-scan-001",
        "scan_status": "COMPLETED",
        "checks_run": checks_run or ["S3-001"],
        "buckets_scanned": 7,
        "findings_count": findings_count,
        "scan_started_at": "2026-11-16T01:00:00+00:00",
        "scan_completed_at": "2026-11-16T01:00:05+00:00"
    }


def make_tables():
    findings_table = Mock()
    history_table = Mock()

    findings_table.get_item.return_value = {}
    findings_table.scan.return_value = {"Items": []}

    return findings_table, history_table


def test_new_finding_is_persisted():
    findings_table, history_table = make_tables()

    result = persist_scan(findings_table, history_table, [S3_FINDING], make_metadata())

    assert result["findings_persisted"] == 1
    assert result["findings_resolved"] == 0
    assert result["history_records_written"] == 2

    saved = findings_table.put_item.call_args.kwargs["Item"]

    assert saved["notification_status"] == "PENDING"
    assert saved["notification_reason"] == "NEW"

    assert saved["finding_id"] == S3_FINDING["finding_id"]
    assert saved["status"] == "NON_COMPLIANT"
    assert saved["first_detected"] == S3_FINDING["detected_at"]

    assert history_table.put_item.call_count == 2


def test_existing_finding_preserves_first_detected():
    findings_table, history_table = make_tables()

    existing = {
        **S3_FINDING,
        "first_detected": "2026-11-10T10:00:00+00:00",
        "created_at": "2026-11-10T10:00:00+00:00",
        "status": "NON_COMPLIANT"
    }

    findings_table.get_item.return_value = {
        "Item": existing
    }

    findings_table.scan.return_value = {
        "Items": [existing]
    }

    persist_scan(
        findings_table,
        history_table,
        [S3_FINDING],
        make_metadata()
    )

    saved = findings_table.put_item.call_args.kwargs["Item"]

    assert saved["first_detected"] == "2026-11-10T10:00:00+00:00"
    assert saved["last_detected"] == S3_FINDING["detected_at"]


def test_missing_finding_is_marked_resolved():
    findings_table, history_table = make_tables()

    old_s3_finding = {
        **S3_FINDING,
        "status": "NON_COMPLIANT"
    }

    old_sg_finding = {
        **S3_FINDING,
        "finding_id": "SG-001#sg-example",
        "check_id": "SG-001",
        "status": "NON_COMPLIANT"
    }

    findings_table.scan.return_value = {
        "Items": [old_s3_finding, old_sg_finding]
    }

    result = persist_scan(
        findings_table,
        history_table,
        [],
        make_metadata(findings_count=0)
    )

    assert result["findings_resolved"] == 1

    findings_table.update_item.assert_called_once()

    update = findings_table.update_item.call_args.kwargs

    assert update["Key"]["finding_id"] == old_s3_finding["finding_id"]

    assert update["ExpressionAttributeValues"][":resolved"] == "RESOLVED"


def test_incomplete_scan_cannot_resolve_findings():
    findings_table, history_table = make_tables()

    metadata = make_metadata()
    metadata["scan_status"] = "FAILED"

    with pytest.raises(ValueError):
        persist_scan(
            findings_table,
            history_table,
            [],
            metadata
        )

    findings_table.put_item.assert_not_called()
    findings_table.update_item.assert_not_called()
    history_table.put_item.assert_not_called()


def test_existing_unresolved_finding_does_not_queue_duplicate_alert():
    findings_table, history_table = make_tables()

    existing = {
        **S3_FINDING,
        "first_detected": "2026-11-10T10:00:00+00:00",
        "status": "NON_COMPLIANT",
        "notification_status": "SENT",
        "notification_reason": "NEW"
    }

    findings_table.get_item.return_value = {
        "Item": existing
    }

    findings_table.scan.return_value = {
        "Items": [existing]
    }

    persist_scan(
        findings_table,
        history_table,
        [S3_FINDING],
        make_metadata()
    )

    saved = findings_table.put_item.call_args.kwargs["Item"]

    assert saved["notification_status"] == "SENT"


def test_reopened_high_finding_queues_new_alert():
    findings_table, history_table = make_tables()

    existing = {
        **S3_FINDING,
        "status": "RESOLVED",
        "notification_status": "SENT"
    }

    findings_table.get_item.return_value = {
        "Item": existing
    }

    findings_table.scan.return_value = {
        "Items": []
    }

    persist_scan(
        findings_table,
        history_table,
        [S3_FINDING],
        make_metadata()
    )

    saved = findings_table.put_item.call_args.kwargs["Item"]

    assert saved["status"] == "NON_COMPLIANT"
    assert saved["notification_status"] == "PENDING"
    assert saved["notification_reason"] == "REOPENED"


def test_pending_notifications_are_retrieved():
    findings_table = Mock()

    pending_finding = {
        "finding_id": "S3-001#test-bucket",
        "severity": "HIGH",
        "status": "NON_COMPLIANT",
        "notification_status": "PENDING"
    }

    findings_table.scan.return_value = {
        "Items": [pending_finding]
    }

    result = get_pending_notifications(findings_table)

    assert len(result) == 1
    assert result[0]["finding_id"] == pending_finding["finding_id"]

    findings_table.scan.assert_called_once()


def test_notification_is_marked_sent():
    findings_table = Mock()

    mark_notification_sent(
        findings_table=findings_table,
        finding_id="S3-001#test-bucket",
        message_id="test-message-123",
        sent_at="2026-11-18T20:00:00+00:00"
    )

    update = findings_table.update_item.call_args.kwargs

    assert update["Key"]["finding_id"] == "S3-001#test-bucket"

    assert (
        update["ExpressionAttributeValues"][":sent"]
        == "SENT"
    )

    assert (
        update["ExpressionAttributeValues"][":message_id"]
        == "test-message-123"
    )


def test_existing_notification_metadata_is_preserved():
    findings_table, history_table = make_tables()

    existing = {
        **S3_FINDING,
        "status": "NON_COMPLIANT",
        "notification_status": "SENT",
        "notification_reason": "INTEGRATION_TEST",
        "sns_message_id": "previous-sns-message-123",
        "notification_sent_at": "2026-11-18T22:20:42+00:00"
    }

    findings_table.get_item.return_value = {
        "Item": existing
    }

    findings_table.scan.return_value = {
        "Items": [existing]
    }

    persist_scan(
        findings_table,
        history_table,
        [S3_FINDING],
        make_metadata()
    )

    saved = findings_table.put_item.call_args.kwargs["Item"]

    assert saved["notification_status"] == "SENT"

    assert (
        saved["sns_message_id"]
        == "previous-sns-message-123"
    )

    assert (
        saved["notification_sent_at"]
        == "2026-11-18T22:20:42+00:00"
    )
