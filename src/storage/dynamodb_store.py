from boto3.dynamodb.conditions import Attr


def _get_active_findings(findings_table, check_id):
    """
    Retrieve all currently unresolved findings
    belonging to a specific security check.

    Handles DynamoDB pagination.
    """

    filter_expression = (
        Attr("check_id").eq(check_id)
        & Attr("status").eq("NON_COMPLIANT")
    )

    scan_kwargs = {
        "FilterExpression": filter_expression
    }

    items = []

    while True:
        response = findings_table.scan(**scan_kwargs)

        items.extend(response.get("Items", []))

        last_key = response.get("LastEvaluatedKey")

        if not last_key:
            break

        scan_kwargs["ExclusiveStartKey"] = last_key

    return items



def _save_current_finding(findings_table, finding, metadata):
    """Create or update a finding and manage its alert state."""

    finding_id = finding["finding_id"]

    response = findings_table.get_item(
        Key={"finding_id": finding_id},
        ConsistentRead=True
    )

    existing = response.get("Item", {})

    # Determine whether this is a new or reopened finding.
    if not existing:
        notification_reason = "NEW"

    elif existing.get("status") == "RESOLVED":
        notification_reason = "REOPENED"

    else:
        notification_reason = None

    item = dict(finding)

    item.update({
        "first_detected": existing.get(
            "first_detected",
            finding["detected_at"]
        ),
        "last_detected": finding["detected_at"],
        "last_seen_scan_id": metadata["scan_id"],
        "created_at": existing.get(
            "created_at",
            metadata["scan_started_at"]
        ),
        "updated_at": metadata["scan_completed_at"],
        "status": "NON_COMPLIANT"
    })

    # Preserve existing notification delivery metadata.
    # PutItem replaces the entire DynamoDB item, so these
    # attributes must be explicitly carried forward.

    for attribute in ("sns_message_id", "notification_sent_at"):
        if attribute in existing:
            item[attribute] = existing[attribute]

    severity = finding.get("severity", "").upper()

    if notification_reason and severity in {"HIGH", "CRITICAL"}:
        # New or reopened severe findings need an alert.
        item["notification_status"] = "PENDING"
        item["notification_reason"] = notification_reason

    elif existing.get("notification_status"):
        # Preserve existing notification state.
        item["notification_status"] = existing["notification_status"]

        if existing.get("notification_reason"):
            item["notification_reason"] = existing["notification_reason"]

    elif severity in {"HIGH", "CRITICAL"}:
        # Avoid retroactively alerting on findings that
        # existed before the notification feature.
        item["notification_status"] = "SUPPRESSED_EXISTING"

    else:
        item["notification_status"] = "NOT_REQUIRED"

    findings_table.put_item(Item=item)

    return notification_reason



def _save_finding_history(history_table, finding, metadata):
    """Store an individual finding snapshot."""

    account_region = (
        f"{metadata['account_id']}#{metadata['region']}"
    )

    scan_record = (
        f"{metadata['scan_started_at']}"
        f"#{metadata['scan_id']}"
        f"#FINDING#{finding['finding_id']}"
    )

    history_item = {
        **finding,
        "account_region": account_region,
        "scan_record": scan_record,
        "scan_id": metadata["scan_id"],
        "record_type": "FINDING",
        "observed_at": metadata["scan_completed_at"]
    }

    history_table.put_item(Item=history_item)


def _resolve_missing_findings(findings_table, current_finding_ids, checks_run, metadata):
    """
    Mark previously active findings as resolved when
    a completed scan no longer detects them.

    Only reconcile checks that completed successfully.
    """

    resolved_count = 0

    for check_id in checks_run:

        active_findings = _get_active_findings(
            findings_table,
            check_id
        )

        for old_finding in active_findings:

            # Never resolve another check's findings.
            if old_finding.get("check_id") != check_id:
                continue

            finding_id = old_finding["finding_id"]

            if finding_id in current_finding_ids:
                continue

            findings_table.update_item(
                Key={"finding_id": finding_id},
                UpdateExpression=(
                    "SET #status = :resolved, "
                    "resolved_at = :resolved_at, "
                    "updated_at = :updated_at, "
                    "resolved_by_scan_id = :scan_id"
                ),
                ExpressionAttributeNames={
                    "#status": "status"
                },
                ExpressionAttributeValues={
                    ":resolved": "RESOLVED",
                    ":resolved_at": metadata["scan_completed_at"],
                    ":updated_at": metadata["scan_completed_at"],
                    ":scan_id": metadata["scan_id"]
                }
            )

            resolved_count += 1

    return resolved_count


def _save_scan_summary(history_table, metadata, findings_count, resolved_count):
    """Store a summary for every successfully completed scan."""

    account_region = (
        f"{metadata['account_id']}#{metadata['region']}"
    )

    scan_record = (
        f"{metadata['scan_started_at']}"
        f"#{metadata['scan_id']}"
        "#SUMMARY"
    )

    history_table.put_item(
        Item={
            "account_region": account_region,
            "scan_record": scan_record,
            "scan_id": metadata["scan_id"],
            "record_type": "SUMMARY",
            "account_id": metadata["account_id"],
            "region": metadata["region"],
            "scan_status": "COMPLETED",
            "checks_run": metadata["checks_run"],
            "buckets_scanned": metadata["buckets_scanned"],
            "security_groups_scanned": metadata.get("security_groups_scanned", 0),
            "findings_count": findings_count,
            "findings_resolved": resolved_count,
            "scan_started_at": metadata["scan_started_at"],
            "scan_completed_at": metadata["scan_completed_at"]
        }
    )


def persist_scan(findings_table, history_table, findings, metadata):
    """
    Persist current findings, historical snapshots
    and scan summaries.

    Reconcile resolved findings only after a successful
    and complete scan.
    """

    if metadata.get("scan_status") != "COMPLETED":
        raise ValueError(
            "Only completed scans can update finding status."
        )

    current_finding_ids = {
        finding["finding_id"] for finding in findings
    }

    # Save the current state and historical snapshot.
    for finding in findings:

        _save_current_finding(
            findings_table,
            finding,
            metadata
        )

        _save_finding_history(
            history_table,
            finding,
            metadata
        )

    # Resolve old findings missing from this completed scan.
    resolved_count = _resolve_missing_findings(
        findings_table,
        current_finding_ids,
        metadata["checks_run"],
        metadata
    )

    # Save a summary even when no findings were detected.
    _save_scan_summary(
        history_table,
        metadata,
        len(findings),
        resolved_count
    )

    return {
        "findings_persisted": len(findings),
        "findings_resolved": resolved_count,
        "history_records_written": len(findings) + 1
    }



def get_pending_notifications(findings_table):
    """
    Retrieve unresolved HIGH and CRITICAL findings
    whose notifications are still pending.

    Handles DynamoDB pagination.
    """

    filter_expression = (
        Attr("status").eq("NON_COMPLIANT")
        & Attr("notification_status").eq("PENDING")
        & Attr("severity").is_in(["HIGH", "CRITICAL"])
    )

    scan_kwargs = {
        "FilterExpression": filter_expression
    }

    pending = []

    while True:
        response = findings_table.scan(**scan_kwargs)

        pending.extend(response.get("Items", []))

        last_key = response.get("LastEvaluatedKey")

        if not last_key:
            break

        scan_kwargs["ExclusiveStartKey"] = last_key

    return pending


def mark_notification_sent(findings_table, finding_id, message_id, sent_at):
    """
    Mark a notification as sent after SNS successfully
    accepts the message.

    The condition prevents overwriting a finding that
    has already been resolved.
    """

    findings_table.update_item(
        Key={"finding_id": finding_id},

        UpdateExpression=(
            "SET notification_status = :sent, "
            "notification_sent_at = :sent_at, "
            "sns_message_id = :message_id"
        ),

        ConditionExpression=(
            Attr("status").eq("NON_COMPLIANT")
            & Attr("notification_status").eq("PENDING")
        ),

        ExpressionAttributeValues={
            ":sent": "SENT",
            ":sent_at": sent_at,
            ":message_id": message_id
        }
    )
