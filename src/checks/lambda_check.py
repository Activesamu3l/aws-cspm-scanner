import json
from datetime import datetime, timezone


def _is_wildcard_principal(principal):
    """Determine whether a policy statement contains a wildcard principal."""

    if principal == "*":
        return True

    if isinstance(principal, dict):
        aws_principal = principal.get("AWS")

        if aws_principal == "*":
            return True

        if isinstance(aws_principal, list) and "*" in aws_principal:
            return True

    return False


def _has_restrictive_source_condition(conditions):
    """Identify supported positive, exact AWS source conditions."""

    if not isinstance(conditions, dict):
        return False

    allowed_operators = {
        "stringequals",
        "arnequals",
        "stringlike",
        "arnlike"
    }

    for operator, operator_conditions in conditions.items():

        if operator.lower() not in allowed_operators:
            continue

        if not isinstance(operator_conditions, dict):
            continue

        for key, value in operator_conditions.items():

            if key.lower() not in (
                "aws:sourceaccount",
                "aws:sourcearn"
            ):
                continue

            values = value if isinstance(value, list) else [value]

            if values and all(
                isinstance(item, str)
                and item != "*"
                and "*" not in item
                for item in values
            ):
                return True

    return False


def _policy_is_public(policy):
    """Return True if a policy contains an unrestricted wildcard principal."""

    if isinstance(policy, str):
        policy = json.loads(policy)

    for statement in policy.get("Statement", []):

        if statement.get("Effect") != "Allow":
            continue

        if not _is_wildcard_principal(statement.get("Principal")):
            continue

        conditions = statement.get("Condition", {})

        if _has_restrictive_source_condition(conditions):
            continue

        return True

    return False


def check_lambda_public_access(lambda_client, account_id, scan_stats=None):
    """
    Identify Lambda functions with unrestricted wildcard invocation policies.

    Returns:
        tuple: (findings, functions_scanned)
    """

    findings = []
    functions_scanned = 0

    if scan_stats is None:
        scan_stats = {}

    paginator = lambda_client.get_paginator("list_functions")

    for page in paginator.paginate():

        for function in page.get("Functions", []):

            functions_scanned += 1

            function_name = function["FunctionName"]
            function_arn = function["FunctionArn"]

            try:
                response = lambda_client.get_policy(
                    FunctionName=function_name
                )

            except lambda_client.exceptions.ResourceNotFoundException:
                # A function without a resource-based policy has no
                # resource-based invocation policy to assess.
                continue

            policy = json.loads(response["Policy"])

            if not _policy_is_public(policy):
                continue

            findings.append({
                "finding_id": f"LAMBDA-001#{function_arn}",
                "check_id": "LAMBDA-001",
                "control_id": "LAMBDA-001",
                "title": "Lambda function allows public access",
                "finding": (
                    "Lambda function has an unrestricted public invocation policy."
                ),
                "severity": "CRITICAL",
                "status": "NON_COMPLIANT",
                "resource_type": "AWS::Lambda::Function",
                "resource_id": function_name,
                "resource_name": function_name,
                "resource_arn": function_arn,
                "account_id": account_id,
                "region": lambda_client.meta.region_name,
                "evidence": {
                    "function_name": function_name,
                    "function_arn": function_arn,
                    "observation": (
                        "The Lambda resource-based policy contains an "
                        "Allow statement with a wildcard principal and "
                        "no recognized restrictive source condition."
                    ),
                },
                "remediation": (
                    "Review the Lambda resource-based policy. Remove "
                    "unintended public invocation permissions and "
                    "restrict access to trusted principals or specific "
                    "AWS source accounts and resources."
                ),
                "detected_at": datetime.now(timezone.utc).isoformat(),
            })

    scan_stats["functions_scanned"] = functions_scanned

    return findings, functions_scanned