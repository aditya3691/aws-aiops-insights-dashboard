def calculate_health_score(
    instance: dict,
    metrics: dict,
    events: list,
) -> dict:
    score = 100
    reasons = []

    state = instance.get("state")

    if state != "running":
        score -= 50
        reasons.append(
            f"Instance state is {state or 'unknown'}."
        )

    cpu_max = metrics.get(
        "CPUUtilization", {}
    ).get("maximum")

    if cpu_max is not None and cpu_max > 85:
        score -= 20
        reasons.append(
            f"CPU utilization reached {cpu_max}%."
        )

    status_failed = metrics.get(
        "StatusCheckFailed", {}
    ).get("maximum")

    if status_failed is not None and status_failed >= 1:
        score -= 35
        reasons.append(
            "EC2 status check failure detected."
        )

    instance_failed = metrics.get(
        "StatusCheckFailed_Instance", {}
    ).get("maximum")

    if instance_failed is not None and instance_failed >= 1:
        score -= 25
        reasons.append(
            "Guest operating system or instance failure detected."
        )

    system_failed = metrics.get(
        "StatusCheckFailed_System", {}
    ).get("maximum")

    if system_failed is not None and system_failed >= 1:
        score -= 25
        reasons.append(
            "AWS host or underlying system failure detected."
        )

    network_change_events = [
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

    if network_change_events:
        score -= 10
        reasons.append(
            "Recent network configuration changes detected."
        )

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
        "reasons": reasons,
    }