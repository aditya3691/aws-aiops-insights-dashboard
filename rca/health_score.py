def calculate_health_score(instance: dict, metrics: dict, events: list) -> dict:
    score = 100
    reasons = []

    if instance.get("state") != "running":
        score -= 50
        reasons.append(f"Instance state is {instance.get('state')}")

    cpu_max = metrics.get("CPUUtilization", {}).get("max")
    if cpu_max and cpu_max > 85:
        score -= 20
        reasons.append(f"High CPU detected: {cpu_max}%")

    status_failed = metrics.get("StatusCheckFailed", {}).get("max")
    if status_failed and status_failed >= 1:
        score -= 40
        reasons.append("EC2 status check failure detected")

    instance_failed = metrics.get("StatusCheckFailed_Instance", {}).get("max")
    if instance_failed and instance_failed >= 1:
        score -= 30
        reasons.append("Instance-level status check failure detected")

    system_failed = metrics.get("StatusCheckFailed_System", {}).get("max")
    if system_failed and system_failed >= 1:
        score -= 30
        reasons.append("System-level AWS host status check failure detected")

    network_change_events = [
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

    if network_change_events:
        score -= 15
        reasons.append("Recent network configuration changes detected")

    score = max(score, 0)

    if score >= 85:
        status = "Healthy"
    elif score >= 60:
        status = "Degraded"
    else:
        status = "Critical"

    return {
        "score": score,
        "status": status,
        "reasons": reasons
    }