from unittest.mock import Mock

from src.checks.cloudtrail_check import check_cloudtrail_logging


ACCOUNT_ID = "123456789012"
REGION = "eu-west-1"

TRAIL_ARN = (
    f"arn:aws:cloudtrail:{REGION}:{ACCOUNT_ID}:trail/test-trail"
)


def create_trail(name="test-trail", multi_region=True):
    return {
        "Name": name,
        "TrailARN": TRAIL_ARN,
        "HomeRegion": REGION,
        "IsMultiRegionTrail": multi_region
    }


def create_client(trails, is_logging=True, selectors=None):

    client = Mock()

    client.describe_trails.return_value = {
        "trailList": trails
    }

    client.get_trail_status.return_value = {
        "IsLogging": is_logging
    }

    client.get_event_selectors.return_value = (
        selectors or {}
    )

    return client


def compliant_basic_selectors():
    return {
        "EventSelectors": [{
            "IncludeManagementEvents": True,
            "ReadWriteType": "All",
            "DataResources": []
        }]
    }


def test_no_trails_generates_high_finding():

    client = create_client([])

    findings, scanned = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert scanned == 0
    assert findings[0]["check_id"] == "CLOUDTRAIL-001"
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["status"] == "NON_COMPLIANT"


def test_single_region_trail_does_not_satisfy_control():

    client = create_client([
        create_trail(multi_region=False)
    ])

    findings, scanned = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert scanned == 1
    client.get_trail_status.assert_not_called()


def test_multi_region_trail_without_logging_is_flagged():

    client = create_client(
        [create_trail()],
        is_logging=False
    )

    findings, _ = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["check_id"] == "CLOUDTRAIL-001"


def test_management_events_disabled_is_flagged():

    selectors = {
        "EventSelectors": [{
            "IncludeManagementEvents": False,
            "ReadWriteType": "All"
        }]
    }

    client = create_client(
        [create_trail()],
        selectors=selectors
    )

    findings, _ = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1


def test_read_only_management_events_are_not_sufficient():

    selectors = {
        "EventSelectors": [{
            "IncludeManagementEvents": True,
            "ReadWriteType": "ReadOnly"
        }]
    }

    client = create_client(
        [create_trail()],
        selectors=selectors
    )

    findings, _ = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1


def test_compliant_multi_region_trail_returns_no_findings():

    client = create_client(
        [create_trail()],
        selectors=compliant_basic_selectors()
    )

    findings, scanned = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert findings == []
    assert scanned == 1


def test_compliant_advanced_selectors_return_no_findings():

    selectors = {
        "AdvancedEventSelectors": [{
            "Name": "Management events",
            "FieldSelectors": [
                {
                    "Field": "eventCategory",
                    "Equals": ["Management"]
                }
            ]
        }]
    }

    client = create_client(
        [create_trail()],
        selectors=selectors
    )

    findings, _ = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert findings == []


def test_restricted_advanced_selector_is_flagged():

    selectors = {
        "AdvancedEventSelectors": [{
            "Name": "Read-only management events",
            "FieldSelectors": [
                {
                    "Field": "eventCategory",
                    "Equals": ["Management"]
                },
                {
                    "Field": "readOnly",
                    "Equals": ["true"]
                }
            ]
        }]
    }

    client = create_client(
        [create_trail()],
        selectors=selectors
    )

    findings, _ = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert len(findings) == 1


def test_one_compliant_trail_among_multiple_is_sufficient():

    first_trail = create_trail(
        name="single-region",
        multi_region=False
    )

    second_trail = {
        "Name": "compliant-trail",
        "TrailARN": (
            f"arn:aws:cloudtrail:{REGION}:{ACCOUNT_ID}:"
            "trail/compliant-trail"
        ),
        "HomeRegion": REGION,
        "IsMultiRegionTrail": True
    }

    selectors = compliant_basic_selectors()

    client = create_client(
        [first_trail, second_trail],
        selectors=selectors
    )

    findings, scanned = check_cloudtrail_logging(
        client, ACCOUNT_ID
    )

    assert findings == []
    assert scanned == 2


def test_scan_inspects_shadow_trails():

    client = create_client([])

    check_cloudtrail_logging(client, ACCOUNT_ID)

    client.describe_trails.assert_called_once_with(
        includeShadowTrails=True
    )