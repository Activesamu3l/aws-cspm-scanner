import json
import logging
import os

from datetime import datetime, timezone
from uuid import uuid4

import boto3

from botocore.config import Config

from checks.s3_check import check_s3_public_access
from checks.security_group_check import check_security_group_exposure
from checks.rds_check import check_rds_encryption
from checks.ebs_check import check_ebs_encryption
from checks.iam_check import check_iam_user_mfa
from checks.lambda_check import check_lambda_public_access
from checks.cloudtrail_check import check_cloudtrail_logging

from storage.dynamodb_store import (
    persist_scan,
    get_pending_notifications,
    mark_notification_sent
)

from notifications.sns_notifier import publish_pending_alerts


logger = logging.getLogger()
logger.setLevel(logging.INFO)


aws_config = Config(
    retries={
        "mode": "standard",
        "total_max_attempts": 8
    }
)


# Initialize AWS clients outside the handler.
sts_client = boto3.client("sts")

s3_client = boto3.client("s3")
s3control_client = boto3.client("s3control")
ec2_client = boto3.client("ec2")
rds_client = boto3.client("rds")
iam_client = boto3.client("iam")
sns_client = boto3.client("sns")
lambda_client = boto3.client("lambda")
cloudtrail_client = boto3.client("cloudtrail")


# DynamoDB connection.
dynamodb = boto3.resource(
    "dynamodb",
    config=aws_config
)

findings_table = dynamodb.Table(
    os.environ["FINDINGS_TABLE"]
)

history_table = dynamodb.Table(
    os.environ["HISTORY_TABLE"]
)


# SNS topic.
sns_topic_arn = os.environ["SNS_TOPIC_ARN"]


def lambda_handler(event, context):

    scan_id = str(uuid4())

    scan_started_at = datetime.now(
        timezone.utc
    ).isoformat()

    logger.info("Starting CSPM scan: %s", scan_id)

    try:
        # Identify AWS account.
        identity = sts_client.get_caller_identity()

        account_id = identity["Account"]
        region = os.environ["AWS_REGION"]

        # -------------------------------------------------
        # CHECK 1: S3 PUBLIC ACCESS DETECTION
        # -------------------------------------------------

        s3_findings = check_s3_public_access(
            s3_client=s3_client,
            s3control_client=s3control_client,
            account_id=account_id
        )

        buckets_scanned = len(
            s3_client.list_buckets().get("Buckets", [])
        )

        # -------------------------------------------------
        # CHECK 2: SECURITY GROUP EXPOSURE DETECTION
        # -------------------------------------------------

        sg_scan_stats = {}

        sg_findings = check_security_group_exposure(
            ec2_client=ec2_client,
            account_id=account_id,
            scan_stats=sg_scan_stats
        )

        security_groups_scanned = (
            sg_scan_stats["security_groups_scanned"]
        )

        # -------------------------------------------------
        # CHECK 3: RDS ENCRYPTION DETECTION
        # -------------------------------------------------

        rds_scan_stats = {}

        rds_findings = check_rds_encryption(
            rds_client=rds_client,
            account_id=account_id,
            scan_stats=rds_scan_stats
        )

        db_instances_scanned = (
            rds_scan_stats["db_instances_scanned"]
        )

        # -------------------------------------------------
        # CHECK 4: EBS ENCRYPTION DETECTION
        # -------------------------------------------------

        ebs_scan_stats = {}

        ebs_findings = check_ebs_encryption(
            ec2_client=ec2_client,
            account_id=account_id,
            scan_stats=ebs_scan_stats
        )

        volumes_scanned = (
            ebs_scan_stats["volumes_scanned"]
        )

        # -------------------------------------------------
        # CHECK 5: IAM USERS WITHOUT MFA
        # -------------------------------------------------

        iam_findings, iam_users_scanned = check_iam_user_mfa(
            iam_client=iam_client,
            account_id=account_id
        )

        # -------------------------------------------------
        # CHECK 6: LAMBDA PUBLIC ACCESS DETECTION
        # -------------------------------------------------

        lambda_scan_stats = {}

        lambda_findings, lambda_functions_scanned = (
            check_lambda_public_access(
                lambda_client=lambda_client,
                account_id=account_id,
                scan_stats=lambda_scan_stats
            )
        )

        # -------------------------------------------------
        # CHECK 7: CLOUDTRAIL MULTI-REGION LOGGING
        # -------------------------------------------------

        cloudtrail_findings, cloudtrail_trails_scanned = (
            check_cloudtrail_logging(
                cloudtrail_client=cloudtrail_client,
                account_id=account_id
            )
        )

        # -------------------------------------------------
        # COMBINE ALL FINDINGS
        # -------------------------------------------------

        findings = (s3_findings + sg_findings + rds_findings + ebs_findings + iam_findings + lambda_findings + cloudtrail_findings)

        # -------------------------------------------------
        # PREPARE SCAN METADATA
        # -------------------------------------------------

        scan_completed_at = datetime.now(
            timezone.utc
        ).isoformat()

        metadata = {
            "scan_id": scan_id,
            "account_id": account_id,
            "region": region,
            "scan_status": "COMPLETED",
            "checks_run": [
                "S3-001",
                "SG-001",
                "RDS-001",
                "EBS-001",
                "IAM-001",
                "LAMBDA-001",
                "CLOUDTRAIL-001"
            ],
            "buckets_scanned": buckets_scanned,
            "security_groups_scanned": security_groups_scanned,
            "db_instances_scanned": db_instances_scanned,
            "volumes_scanned": volumes_scanned,
            "iam_users_scanned": iam_users_scanned,
            "lambda_functions_scanned": lambda_functions_scanned,
            "cloudtrail_trails_scanned": cloudtrail_trails_scanned,
            "findings_count": len(findings),
            "scan_started_at": scan_started_at,
            "scan_completed_at": scan_completed_at,
        }

        # -------------------------------------------------
        # PERSIST FINDINGS AND SCAN HISTORY
        # -------------------------------------------------

        persistence = persist_scan(
            findings_table=findings_table,
            history_table=history_table,
            findings=findings,
            metadata=metadata
        )

        # -------------------------------------------------
        # RETRIEVE PENDING NOTIFICATIONS
        # -------------------------------------------------

        pending_notifications = get_pending_notifications(
            findings_table
        )

        # -------------------------------------------------
        # PUBLISH SNS ALERTS
        # -------------------------------------------------

        alert_result = publish_pending_alerts(
            sns_client=sns_client,
            topic_arn=sns_topic_arn,
            findings=pending_notifications,
            metadata=metadata
        )

        alerts_marked_sent = 0
        alert_mark_failures = 0

        # -------------------------------------------------
        # UPDATE NOTIFICATION DELIVERY STATUS
        # -------------------------------------------------

        for alert in alert_result["published"]:

            try:
                mark_notification_sent(
                    findings_table=findings_table,
                    finding_id=alert["finding_id"],
                    message_id=alert["message_id"],
                    sent_at=datetime.now(
                        timezone.utc
                    ).isoformat()
                )

                alerts_marked_sent += 1

            except Exception:
                alert_mark_failures += 1

                logger.exception(
                    "Could not update notification status: %s",
                    alert["finding_id"]
                )

        notification_summary = {
            "pending_alerts_found": len(
                pending_notifications
            ),
            "alerts_published": len(
                alert_result["published"]
            ),
            "alerts_marked_sent": alerts_marked_sent,
            "alerts_publish_failed": len(
                alert_result["failed"]
            ),
            "alerts_mark_failed": alert_mark_failures
        }

        # -------------------------------------------------
        # FINAL SCAN RESPONSE
        # -------------------------------------------------

        result = {
            **metadata,
            "findings": findings,
            "persistence": persistence,
            "notifications": notification_summary
        }

        logger.info(
            "CSPM scan completed: %s",
            json.dumps(result, default=str)
        )

        return {
            "statusCode": 200,
            "body": json.dumps(result, default=str)
        }

    except Exception:
        logger.exception(
            "CSPM scan failed: %s",
            scan_id
        )
        raise
