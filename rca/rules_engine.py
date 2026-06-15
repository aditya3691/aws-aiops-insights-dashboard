def generate_rule_based_findings(
    instance: dict,
    metrics: dict,
    events: list,
) -> list[dict]:
    findings = []

    state = instance.get("state")

    if state != "running":
        findings.append(
            {
                "category": "EC2 lifecycle",
                "severity": "High",
                "finding": (
                    f"Instance is currently "
                    f"{state or 'unknown'}."
                ),
                "confidence": 0.95,
                "evidence": (
                    "EC2 instance state returned by "
                    "DescribeInstances."
                ),
                "recommendation": (
                    "Review CloudTrail lifecycle events "
                    "and start or replace the instance."
                ),
            }
        )

    cpu_max = metrics.get(
        "CPUUtilization", {}
    ).get("maximum")

    if cpu_max is not None and cpu_max > 85:
        findings.append(
            {
                "category": "Capacity",
                "severity": "Medium",
                "finding": (
                    f"CPU utilization reached {cpu_max}%."
                ),
                "confidence": 0.80,
                "evidence": (
                    "CloudWatch CPUUtilization maximum."
                ),
                "recommendation": (
                    "Inspect processes, resize the instance, "
                    "or scale horizontally."
                ),
            }
        )

    instance_failed = metrics.get(
        "StatusCheckFailed_Instance", {}
    ).get("maximum")

    if (
        instance_failed is not None
        and instance_failed >= 1
    ):
        findings.append(
            {
                "category": "Instance failure",
                "severity": "High",
                "finding": (
                    "The instance-level status check failed."
                ),
                "confidence": 0.90,
                "evidence": (
                    "StatusCheckFailed_Instance was at least 1."
                ),
                "recommendation": (
                    "Inspect operating system logs, memory, disk, "
                    "network configuration, and application health."
                ),
            }
        )

    system_failed = metrics.get(
        "StatusCheckFailed_System", {}
    ).get("maximum")

    if (
        system_failed is not None
        and system_failed >= 1
    ):
        findings.append(
            {
                "category": "AWS host failure",
                "severity": "High",
                "finding": (
                    "The underlying AWS host status check failed."
                ),
                "confidence": 0.90,
                "evidence": (
                    "StatusCheckFailed_System was at least 1."
                ),
                "recommendation": (
                    "Stop and start the instance or replace it "
                    "through an Auto Scaling Group."
                ),
            }
        )

    network_events = [
        event
        for event in events
        if event.get("event_name")
        in {
            "AuthorizeSecurityGroupIngress",
            "RevokeSecurityGroupIngress",
            "AuthorizeSecurityGroupEgress",
            "RevokeSecurityGroupEgress",
            "CreateRoute",
            "ReplaceRoute",
            "DeleteRoute",
            "ModifyNetworkInterfaceAttribute",
        }
    ]

    if network_events:
        findings.append(
            {
                "category": "Network configuration drift",
                "severity": "Medium",
                "finding": (
                    "Recent network-related changes were detected."
                ),
                "confidence": 0.75,
                "evidence": (
                    f"{len(network_events)} relevant "
                    "CloudTrail events were found."
                ),
                "recommendation": (
                    "Review security group, route table, "
                    "and ENI changes."
                ),
            }
        )

    if not findings:
        findings.append(
            {
                "category": "No strong signal",
                "severity": "Low",
                "finding": (
                    "No direct failure was detected from "
                    "the current telemetry."
                ),
                "confidence": 0.40,
                "evidence": (
                    "EC2 state, core CloudWatch metrics, "
                    "and CloudTrail events appeared normal."
                ),
                "recommendation": (
                    "Add memory, disk, application logs, "
                    "load balancer metrics, and VPC Flow Logs."
                ),
            }
        )

    return findings