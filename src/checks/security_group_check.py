from datetime import datetime, timezone


PUBLIC_IPV4_CIDR = "0.0.0.0/0"
PUBLIC_IPV6_CIDR = "::/0"


# Common sensitive services and administrative interfaces.
HIGH_RISK_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    5433: "PostgreSQL alternate",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    27017: "MongoDB",
    6379: "Redis",
    2375: "Docker API",
    9200: "Elasticsearch",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM over HTTPS"
}


# Common public-facing web ports.
PUBLIC_WEB_PORTS = {80, 443}


def _normalize_protocol(protocol):
    """Normalize AWS protocol identifiers."""

    protocol = str(protocol).lower()

    if protocol == "-1":
        return "ALL"

    if protocol in {"tcp", "6"}:
        return "TCP"

    if protocol in {"udp", "17"}:
        return "UDP"

    return protocol.upper()


def _classify_rule(permission):
    """
    Classify an inbound TCP/UDP rule.

    Returns:
        (severity, exposed_services)

    Returns (None, []) when the rule is outside
    the detection scope or explicitly excluded.
    """

    protocol = _normalize_protocol(
        permission.get("IpProtocol", "")
    )

    # All protocols and ports exposed publicly.
    if protocol == "ALL":
        return "CRITICAL", ["ALL_TRAFFIC"]

    # This initial detection focuses on TCP and UDP.
    if protocol not in {"TCP", "UDP"}:
        return None, []

    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")

    if from_port is None or to_port is None:
        return None, []

    # Identify sensitive services included in the range.
    exposed_services = [
        service
        for port, service in HIGH_RISK_PORTS.items()
        if from_port <= port <= to_port
    ]

    if exposed_services:
        return "HIGH", exposed_services

    # Exclude individual HTTP/HTTPS rules.
    if from_port == to_port and from_port in PUBLIC_WEB_PORTS:
        return None, []

    # Other publicly exposed TCP/UDP ports.
    return "MEDIUM", []


def check_security_group_exposure(ec2_client, account_id, scan_stats=None):
    """
    Identify Security Groups with unrestricted inbound
    IPv4 or IPv6 access.

    Returns standardized CSPM security findings.
    """

    findings = []

    if scan_stats is not None:
        scan_stats["security_groups_scanned"] = 0

    region = ec2_client.meta.region_name

    paginator = ec2_client.get_paginator(
        "describe_security_groups"
    )

    # Paginate through all Security Groups.
    for page in paginator.paginate():

        for group in page.get("SecurityGroups", []):

            if scan_stats is not None:
                scan_stats["security_groups_scanned"] += 1

            group_id = group["GroupId"]

            group_name = group.get(
                "GroupName", "Unknown"
            )

            vpc_id = group.get("VpcId")

            # Inspect inbound rules only.
            for permission in group.get(
                "IpPermissions", []
            ):

                # Collect unrestricted IPv4 and IPv6 sources.
                public_sources = []

                for ip_range in permission.get("IpRanges", []):

                    cidr = ip_range.get("CidrIp")

                    if cidr == PUBLIC_IPV4_CIDR:
                        public_sources.append(cidr)

                for ip_range in permission.get("Ipv6Ranges", []):

                    cidr = ip_range.get("CidrIpv6")

                    if cidr == PUBLIC_IPV6_CIDR:
                        public_sources.append(cidr)

                # No unrestricted source found.
                if not public_sources:
                    continue

                # Evaluate the inbound rule.
                severity, services = _classify_rule(
                    permission
                )

                if severity is None:
                    continue

                protocol = _normalize_protocol(
                    permission.get("IpProtocol")
                )

                from_port = permission.get("FromPort")
                to_port = permission.get("ToPort")

                if protocol == "ALL":
                    port_range = "ALL"

                elif from_port == to_port:
                    port_range = str(from_port)

                else:
                    port_range = f"{from_port}-{to_port}"

                # Generate a distinct finding for each public source.
                for cidr in sorted(set(public_sources)):

                    finding_id = (
                        f"SG-001#{group_id}#"
                        f"{cidr}#{protocol}#{port_range}"
                    )

                    if severity == "CRITICAL":
                        description = (
                            "All inbound protocols and ports "
                            "are exposed to the internet."
                        )

                    elif services:
                        description = (
                            f"{', '.join(services)} exposed "
                            "to the internet."
                        )

                    else:
                        description = (
                            f"Port range {port_range} is "
                            "exposed to the internet."
                        )

                    findings.append({
                        "finding_id": finding_id,
                        "check_id": "SG-001",
                        "resource_id": group_id,
                        "resource_arn": (
                            f"arn:aws:ec2:{region}:"
                            f"{account_id}:security-group/{group_id}"
                        ),
                        "resource_type": (
                            "AWS::EC2::SecurityGroup"
                        ),
                        "resource_name": group_name,
                        "vpc_id": vpc_id,
                        "severity": severity,
                        "status": "NON_COMPLIANT",
                        "finding": (
                            "Security Group has overly "
                            "permissive inbound access."
                        ),
                        "evidence": [
                            f"Source CIDR: {cidr}",
                            f"Protocol: {protocol}",
                            f"Port range: {port_range}",
                            f"Exposure: {description}"
                        ],
                        "remediation": (
                            "Restrict inbound access to trusted "
                            "IP ranges or appropriate referenced "
                            "Security Groups. Remove unnecessary "
                            "public ingress rules."
                        ),
                        "detected_at": datetime.now(
                            timezone.utc
                        ).isoformat()
                    })

    return findings
