def generate_rule_based_findings(instance: dict, metrics: dict, events: list) -> list:
    findings = []

    if instance.get("state") != "running":
        findings.append({
            "category": "EC2 Lifecycle",
            "finding": f"Instance is currently {instance.get('state')}",
            "severity": "High",
            "confidence": 0.95,
            "evidence": "EC2 DescribeInstances state field",
            "recommendation": "Start or replace the instance after validating why it stopped."
        })

    cpu_max = metrics.get("CPUUtilization", {}).get("max")
    if cpu_max and cpu_max > 85:
        findings.append({
            "category": "Capacity",
            "finding": f"High CPU utilization detected: {cpu_max}%",
            "severity": "Medium",
            "confidence": 0.75,
            "evidence": "CloudWatch CPUUtilization metric",
            "recommendation": "Scale out, resize the instance, or inspect runaway processes."
        })

    status_failed = metrics.get("StatusCheckFailed", {}).get("max")
    if status_failed and status_failed >= 1:
        findings.append({
            "category": "Availability",
            "finding": "EC2 status check failure detected",
            "severity": "High",
            "confidence": 0.90,
            "evidence": "CloudWatch StatusCheckFailed metric",
            "recommendation": "Check system and instance status metrics. Reboot, stop/start, or replace instance."
        })

    network_events = [
        e for e in events
        if e["event_name"] in [
            "AuthorizeSecurityGroupIngress",
            "RevokeSecurityGroupIngress",
            "AuthorizeSecurityGroupEgress",
            "RevokeSecurityGroupEgress",
            "CreateRoute",
            "ReplaceRoute",
            "DeleteRoute",
            "ModifyNetworkInterfaceAttribute"
        ]
    ]

    if network_events:
        findings.append({
            "category": "Network Configuration Drift",
            "finding": "Recent network-related AWS change detected",
            "severity": "Medium",
            "confidence": 0.80,
            "evidence": f"{len(network_events)} CloudTrail network events found",
            "recommendation": "Review recent security group, route table, and ENI changes."
        })

    if not findings:
        findings.append({
            "category": "No Strong Signal",
            "finding": "No obvious EC2, status check, CPU, or network-change issue detected",
            "severity": "Low",
            "confidence": 0.40,
            "evidence": "Available metrics and events did not show a direct failure signal",
            "recommendation": "Add application logs, memory, disk, and network flow logs for deeper diagnosis."
        })

    return findings