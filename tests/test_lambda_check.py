import json
from unittest.mock import Mock

from src.checks.lambda_check import check_lambda_public_access
from src.storage.dynamodb_store import persist_scan


ACCOUNT_ID = "123456789012"
REGION = "eu-west-1"


def create_lambda_client(functions, policies):
    client = Mock()
    client.meta.region_name = REGION

    paginator = Mock()
    paginator.paginate.return_value = [
        {"Functions": functions}
    ]

    client.get_paginator.return_value = paginator

    client.get_policy.side_effect = lambda FunctionName: {
        "Policy": json.dumps(policies[FunctionName])
    }

    client.exceptions.ResourceNotFoundException = type(
        "ResourceNotFoundException",
        (Exception,),
        {}
    )

    return client


def create_function(name):
    return {
        "FunctionName": name,
        "FunctionArn": (
            f"arn:aws:lambda:{REGION}:{ACCOUNT_ID}:"
            f"function:{name}"
        )
    }


def test_no_functions_returns_no_findings():
    client = create_lambda_client([], {})
    findings, scanned = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert findings == []
    assert scanned == 0


def test_public_function_generates_critical_finding():
    functions = [create_function("public-function")]

    policies = {
        "public-function": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "lambda:InvokeFunction",
                "Resource": functions[0]["FunctionArn"]
            }]
        }
    }

    client = create_lambda_client(functions, policies)

    findings, scanned = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert scanned == 1
    assert len(findings) == 1
    assert findings[0]["finding_id"] == (
        f"LAMBDA-001#{functions[0]['FunctionArn']}"
    )
    assert findings[0]["check_id"] == "LAMBDA-001"
    assert findings[0]["control_id"] == "LAMBDA-001"
    assert findings[0]["finding"]
    assert findings[0]["detected_at"]
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["status"] == "NON_COMPLIANT"


def test_aws_wildcard_principal_is_flagged():
    functions = [create_function("wildcard-aws")]

    policies = {
        "wildcard-aws": {
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "lambda:InvokeFunction"
            }]
        }
    }

    client = create_lambda_client(functions, policies)

    findings, _ = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1


def test_restricted_principal_is_not_flagged():
    functions = [create_function("restricted-function")]

    policies = {
        "restricted-function": {
            "Statement": [{
                "Effect": "Allow",
                "Principal": {
                    "AWS": "arn:aws:iam::123456789012:root"
                },
                "Action": "lambda:InvokeFunction"
            }]
        }
    }

    client = create_lambda_client(functions, policies)

    findings, _ = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert findings == []


def test_source_account_condition_is_not_flagged():
    functions = [create_function("source-restricted")]

    policies = {
        "source-restricted": {
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "lambda:InvokeFunction",
                "Condition": {
                    "StringEquals": {
                        "AWS:SourceAccount": ACCOUNT_ID
                    }
                }
            }]
        }
    }

    client = create_lambda_client(functions, policies)

    findings, _ = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert findings == []


def test_source_arn_condition_is_not_flagged():
    functions = [create_function("arn-restricted")]

    policies = {
        "arn-restricted": {
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "lambda:InvokeFunction",
                "Condition": {
                    "ArnLike": {
                        "AWS:SourceArn": (
                            "arn:aws:s3:::example-bucket"
                        )
                    }
                }
            }]
        }
    }

    client = create_lambda_client(functions, policies)

    findings, _ = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert findings == []


def test_deny_statement_is_not_flagged():
    functions = [create_function("deny-function")]

    policies = {
        "deny-function": {
            "Statement": [{
                "Effect": "Deny",
                "Principal": "*",
                "Action": "lambda:InvokeFunction"
            }]
        }
    }

    client = create_lambda_client(functions, policies)

    findings, _ = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert findings == []


def test_scan_stats_are_populated():
    functions = [
        create_function("function-a"),
        create_function("function-b")
    ]

    policies = {
        "function-a": {"Statement": []},
        "function-b": {"Statement": []}
    }

    client = create_lambda_client(functions, policies)
    stats = {}

    findings, scanned = check_lambda_public_access(
        client, ACCOUNT_ID, stats
    )

    assert findings == []
    assert scanned == 2
    assert stats["functions_scanned"] == 2


def test_negated_source_condition_does_not_hide_public_access():
    functions = [create_function("negated-source")]

    policies = {
        "negated-source": {
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "lambda:InvokeFunction",
                "Condition": {
                    "StringNotEquals": {
                        "AWS:SourceAccount": ACCOUNT_ID
                    }
                }
            }]
        }
    }

    client = create_lambda_client(functions, policies)

    findings, _ = check_lambda_public_access(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1

def test_lambda_finding_is_accepted_by_dynamodb_persistence():
    functions = [create_function("persistable-public-function")]
    policies = {
        "persistable-public-function": {
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "lambda:InvokeFunction",
            }]
        }
    }
    client = create_lambda_client(functions, policies)
    findings, _ = check_lambda_public_access(client, ACCOUNT_ID)

    findings_table = Mock()
    history_table = Mock()
    findings_table.get_item.return_value = {}
    findings_table.scan.return_value = {"Items": []}

    metadata = {
        "account_id": ACCOUNT_ID,
        "region": REGION,
        "scan_id": "lambda-contract-test",
        "scan_status": "COMPLETED",
        "checks_run": ["LAMBDA-001"],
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
    assert saved["check_id"] == "LAMBDA-001"
    assert saved["finding_id"] == findings[0]["finding_id"]
