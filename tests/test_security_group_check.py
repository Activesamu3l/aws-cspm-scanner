from unittest.mock import Mock

from src.checks.security_group_check import (
    check_security_group_exposure
)


ACCOUNT_ID = "123456789012"


def make_group(permissions=None):
    return {
        "GroupId": "sg-0123456789abcdef0",
        "GroupName": "test-security-group",
        "VpcId": "vpc-0123456789abcdef0",
        "IpPermissions": permissions or []
    }


def make_permission(
    protocol="tcp",
    from_port=22,
    to_port=22,
    ipv4=None,
    ipv6=None
):
    permission = {
        "IpProtocol": protocol,
        "IpRanges": [
            {"CidrIp": cidr} for cidr in (ipv4 or [])
        ],
        "Ipv6Ranges": [
            {"CidrIpv6": cidr} for cidr in (ipv6 or [])
        ]
    }

    if from_port is not None:
        permission["FromPort"] = from_port

    if to_port is not None:
        permission["ToPort"] = to_port

    return permission


def make_ec2_client(groups):
    ec2 = Mock()

    ec2.meta.region_name = "eu-west-1"

    paginator = Mock()

    paginator.paginate.return_value = iter([
        {"SecurityGroups": groups}
    ])

    ec2.get_paginator.return_value = paginator

    return ec2


def test_no_security_groups_returns_no_findings():
    ec2 = make_ec2_client([])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert findings == []


def test_public_ssh_ipv4_generates_high_finding():
    group = make_group([
        make_permission(
            ipv4=["0.0.0.0/0"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["check_id"] == "SG-001"
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["status"] == "NON_COMPLIANT"
    assert "SSH" in findings[0]["evidence"][3]


def test_public_rdp_ipv6_generates_high_finding():
    group = make_group([
        make_permission(
            from_port=3389,
            to_port=3389,
            ipv6=["::/0"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "::/0" in findings[0]["finding_id"]


def test_all_protocols_open_to_internet_is_critical():
    group = make_group([
        make_permission(
            protocol="-1",
            ipv4=["0.0.0.0/0"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "CRITICAL"


def test_public_database_port_generates_high_finding():
    group = make_group([
        make_permission(
            from_port=5432,
            to_port=5432,
            ipv4=["0.0.0.0/0"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert "PostgreSQL" in findings[0]["evidence"][3]


def test_port_range_containing_ssh_generates_high_finding():
    group = make_group([
        make_permission(
            from_port=20,
            to_port=25,
            ipv4=["0.0.0.0/0"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


def test_other_public_port_generates_medium_finding():
    group = make_group([
        make_permission(
            from_port=8080,
            to_port=8080,
            ipv4=["0.0.0.0/0"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"


def test_public_http_port_is_ignored():
    group = make_group([
        make_permission(
            from_port=80,
            to_port=80,
            ipv4=["0.0.0.0/0"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert findings == []


def test_restricted_ipv4_range_is_not_flagged():
    group = make_group([
        make_permission(
            ipv4=["203.0.113.0/24"]
        )
    ])

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert findings == []


def test_outbound_rules_are_not_inspected():
    group = make_group([])

    group["IpPermissionsEgress"] = [
        make_permission(
            protocol="-1",
            ipv4=["0.0.0.0/0"]
        )
    ]

    ec2 = make_ec2_client([group])

    findings = check_security_group_exposure(
        ec2, ACCOUNT_ID
    )

    assert findings == []


def test_pagination_inspects_multiple_pages():
    ec2 = make_ec2_client([])

    paginator = ec2.get_paginator.return_value

    paginator.paginate.return_value = iter([
        {
            "SecurityGroups": [
                make_group([])
            ]
        },
        {
            "SecurityGroups": [
                make_group([
                    make_permission(
                        ipv4=["0.0.0.0/0"]
                    )
                ])
            ]
        }
    ])

    scan_stats = {}

    findings = check_security_group_exposure(
        ec2,
        ACCOUNT_ID,
        scan_stats=scan_stats
    )

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert scan_stats["security_groups_scanned"] == 2
