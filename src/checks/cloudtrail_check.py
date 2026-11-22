from datetime import datetime, timezone


def _captures_all_management_events(selector_response):
    """
    Determine whether selectors capture read and write
    management events.

    Supports basic and advanced CloudTrail event selectors.
    """

    # Basic event selectors.
    for selector in selector_response.get("EventSelectors", []):

        if (
            selector.get("IncludeManagementEvents") is True
            and selector.get("ReadWriteType", "All").upper() == "ALL"
            and not selector.get("ExcludeManagementEventSources")
        ):
            return True

    # Advanced event selectors.
    for selector in selector_response.get("AdvancedEventSelectors", []):

        field_selectors = selector.get("FieldSelectors", [])

        category_selectors = [
            item for item in field_selectors
            if item.get("Field") == "eventCategory"
        ]

        read_only_selectors = [
            item for item in field_selectors
            if item.get("Field") == "readOnly"
        ]

        # Other fields could restrict the management events logged.
        allowed_fields = {"eventCategory", "readOnly"}

        if any(
            item.get("Field") not in allowed_fields
            for item in field_selectors
        ):
            continue

        if len(category_selectors) != 1:
            continue

        category = category_selectors[0]

        if (
            set(category.keys()) != {"Field", "Equals"}
            or category.get("Equals") != ["Management"]
        ):
            continue

        # Without a readOnly selector, both read and write
        # management events are included.
        if not read_only_selectors:
            return True

        if len(read_only_selectors) != 1:
            continue

        read_only = read_only_selectors[0]

        values = {
            str(value).lower()
            for value in read_only.get("Equals", [])
        }

        if (
            set(read_only.keys()) == {"Field", "Equals"}
            and values == {"true", "false"}
        ):
            return True

    return False


def check_cloudtrail_logging(cloudtrail_client, account_id):
    """
    Check whether at least one multi-region CloudTrail
    trail actively records read and write management events.

    Returns:
        tuple: (findings, trails_scanned)
    """

    findings = []
    trails_scanned = 0

    response = cloudtrail_client.describe_trails(
        includeShadowTrails=True
    )

    trails = response.get("trailList", [])

    seen_trails = set()
    assessments = []

    for trail in trails:

        trail_arn = trail.get("TrailARN")
        trail_name = trail.get("Name")
        trail_identifier = trail_arn or trail_name

        if not trail_identifier:
            raise ValueError(
                "CloudTrail returned a trail without an ARN or name."
            )

        if trail_identifier in seen_trails:
            continue

        seen_trails.add(trail_identifier)
        trails_scanned += 1

        # Only multi-region trails can satisfy this control.
        if trail.get("IsMultiRegionTrail") is not True:
            continue

        status = cloudtrail_client.get_trail_status(
            Name=trail_identifier
        )

        is_logging = status.get("IsLogging", False)

        if not is_logging:
            assessments.append({
                "trail_name": trail_name,
                "trail_arn": trail_arn,
                "is_multi_region": True,
                "is_logging": False,
                "management_events_configured": False
            })
            continue

        selectors = cloudtrail_client.get_event_selectors(
            TrailName=trail_identifier
        )

        management_events_enabled = (
            _captures_all_management_events(selectors)
        )

        assessments.append({
            "trail_name": trail_name,
            "trail_arn": trail_arn,
            "is_multi_region": True,
            "is_logging": True,
            "management_events_configured": (
                management_events_enabled
            )
        })

        # One correctly configured trail is sufficient.
        if management_events_enabled:
            return findings, trails_scanned

    # No qualifying multi-region trail was found.
    findings.append({
        "finding_id": f"CLOUDTRAIL-001#ACCOUNT#{account_id}",
        "check_id": "CLOUDTRAIL-001",
        "control_id": "CLOUDTRAIL-001",
        "title": "CloudTrail multi-region management event logging is not compliant",
        "finding": (
            "The AWS account does not have an actively logging "
            "multi-region CloudTrail trail capturing all read "
            "and write management events."
        ),
        "severity": "HIGH",
        "status": "NON_COMPLIANT",
        "resource_type": "AWS::::Account",
        "resource_id": account_id,
        "resource_name": account_id,
        "resource_arn": f"arn:aws:iam::{account_id}:root",
        "account_id": account_id,
        "region": "global",
        "evidence": {
            "trails_scanned": trails_scanned,
            "trail_assessments": assessments,
            "observation": (
                "No qualifying multi-region CloudTrail trail "
                "was found that is actively logging and "
                "capturing read and write management events."
            )
        },
        "remediation": (
            "Create or update a multi-region CloudTrail trail. "
            "Enable management event logging for both read "
            "and write operations, start logging, and verify "
            "the trail configuration."
        ),
        "detected_at": datetime.now(timezone.utc).isoformat()
    })

    return findings, trails_scanned