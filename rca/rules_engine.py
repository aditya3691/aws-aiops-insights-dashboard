from __future__ import annotations


def _sort_events(
    events: list[dict],
) -> list[dict]:
    return sorted(
        events,
        key=lambda event: (
            event.get("event_time")
            or ""
        ),
        reverse=True,
    )


def generate_rule_based_findings(
    instance: dict,
    metrics: dict,
    events: list,
) -> list[dict]:
    findings: list[dict] = []

    state = instance.get("state")

    lifecycle_events = _sort_events(
        [
            event
            for event in events
            if event.get("event_name")
            in {
                "RunInstances",
                "StartInstances",
                "StopInstances",
                "RebootInstances",
                "TerminateInstances",
            }
            and event.get(
                "is_instance_related",
                False,
            )
        ]
    )

    stop_events = [
        event
        for event in lifecycle_events
        if event.get("event_name")
        == "StopInstances"
    ]

    start_events = [
        event
        for event in lifecycle_events
        if event.get("event_name")
        == "StartInstances"
    ]

    reboot_events = [
        event
        for event in lifecycle_events
        if event.get("event_name")
        == "RebootInstances"
    ]

    terminate_events = [
        event
        for event in lifecycle_events
        if event.get("event_name")
        == "TerminateInstances"
    ]

    # -----------------------------------------------------
    # Current EC2 state correlation
    # -----------------------------------------------------

    if state == "stopped":
        if stop_events:
            latest_stop = stop_events[0]

            findings.append(
                {
                    "category": (
                        "EC2 lifecycle action"
                    ),
                    "severity": "High",
                    "finding": (
                        "The instance is currently stopped, "
                        "and CloudTrail recorded a matching "
                        "StopInstances action."
                    ),
                    "confidence": 0.99,
                    "evidence": (
                        "DescribeInstances reports "
                        "state=stopped. CloudTrail recorded "
                        f"StopInstances at "
                        f"{latest_stop.get('event_time', 'Unknown')} "
                        f"by "
                        f"{latest_stop.get('username', 'Unknown')} "
                        f"from "
                        f"{latest_stop.get('source_ip', 'Unknown')}."
                    ),
                    "recommendation": (
                        "Confirm whether the stop action was "
                        "authorized. Start the instance after "
                        "approval and review the initiating IAM "
                        "identity."
                    ),
                }
            )

        else:
            findings.append(
                {
                    "category": (
                        "EC2 stopped state"
                    ),
                    "severity": "High",
                    "finding": (
                        "The instance is currently stopped, "
                        "but no matching StopInstances event "
                        "was found in the available CloudTrail "
                        "feed."
                    ),
                    "confidence": 0.70,
                    "evidence": (
                        "DescribeInstances confirms "
                        "state=stopped. The initiating action "
                        "and actor are not confirmed."
                    ),
                    "recommendation": (
                        "Verify the AWS Region, account, "
                        "CloudTrail permissions and event "
                        "history. Also determine whether the "
                        "instance was shut down from inside "
                        "the operating system."
                    ),
                }
            )

    elif state == "running":
        if start_events:
            latest_start = start_events[0]

            findings.append(
                {
                    "category": (
                        "EC2 running state"
                    ),
                    "severity": "Low",
                    "finding": (
                        "The instance is running, and "
                        "CloudTrail recorded a matching "
                        "StartInstances action."
                    ),
                    "confidence": 0.98,
                    "evidence": (
                        "DescribeInstances reports "
                        "state=running. CloudTrail recorded "
                        f"StartInstances at "
                        f"{latest_start.get('event_time', 'Unknown')} "
                        f"by "
                        f"{latest_start.get('username', 'Unknown')}."
                    ),
                    "recommendation": (
                        "Continue monitoring CloudWatch "
                        "metrics, logs and recent configuration "
                        "changes."
                    ),
                }
            )

        else:
            findings.append(
                {
                    "category": "EC2 state",
                    "severity": "Low",
                    "finding": (
                        "The instance is currently running."
                    ),
                    "confidence": 0.95,
                    "evidence": (
                        "DescribeInstances reports "
                        "state=running."
                    ),
                    "recommendation": (
                        "Continue monitoring CloudWatch "
                        "metrics, logs and configuration "
                        "changes."
                    ),
                }
            )

    elif state == "terminated":
        if terminate_events:
            latest_terminate = (
                terminate_events[0]
            )

            findings.append(
                {
                    "category": (
                        "EC2 termination"
                    ),
                    "severity": "Critical",
                    "finding": (
                        "The instance is terminated, and "
                        "CloudTrail recorded a matching "
                        "TerminateInstances action."
                    ),
                    "confidence": 0.99,
                    "evidence": (
                        "DescribeInstances reports "
                        "state=terminated. CloudTrail recorded "
                        f"TerminateInstances at "
                        f"{latest_terminate.get('event_time', 'Unknown')} "
                        f"by "
                        f"{latest_terminate.get('username', 'Unknown')}."
                    ),
                    "recommendation": (
                        "Confirm whether termination was "
                        "authorized and recover the workload "
                        "from an AMI, launch template or "
                        "Auto Scaling Group."
                    ),
                }
            )

        else:
            findings.append(
                {
                    "category": (
                        "EC2 termination"
                    ),
                    "severity": "Critical",
                    "finding": (
                        "The instance is terminated, but no "
                        "matching TerminateInstances event "
                        "was found."
                    ),
                    "confidence": 0.75,
                    "evidence": (
                        "DescribeInstances reports "
                        "state=terminated."
                    ),
                    "recommendation": (
                        "Review CloudTrail in the correct "
                        "Region and account."
                    ),
                }
            )

    elif state:
        findings.append(
            {
                "category": (
                    "EC2 lifecycle state"
                ),
                "severity": "Medium",
                "finding": (
                    f"The instance is currently {state}."
                ),
                "confidence": 0.90,
                "evidence": (
                    f"DescribeInstances reports "
                    f"state={state}."
                ),
                "recommendation": (
                    "Review CloudTrail lifecycle events "
                    "and confirm whether the transition is "
                    "expected."
                ),
            }
        )

    # -----------------------------------------------------
    # Reboot evidence
    # -----------------------------------------------------

    if reboot_events:
        latest_reboot = reboot_events[0]

        findings.append(
            {
                "category": "EC2 reboot",
                "severity": "Medium",
                "finding": (
                    "A recent RebootInstances action was "
                    "recorded for this instance."
                ),
                "confidence": 0.98,
                "evidence": (
                    f"CloudTrail recorded RebootInstances "
                    f"at "
                    f"{latest_reboot.get('event_time', 'Unknown')} "
                    f"by "
                    f"{latest_reboot.get('username', 'Unknown')}."
                ),
                "recommendation": (
                    "Confirm whether the reboot was planned "
                    "and correlate it with application and "
                    "system logs."
                ),
            }
        )

    # -----------------------------------------------------
    # CloudWatch metrics
    # -----------------------------------------------------

    cpu_max = (
        metrics.get(
            "CPUUtilization",
            {},
        ).get("maximum")
    )

    if cpu_max is not None and cpu_max > 85:
        findings.append(
            {
                "category": "Capacity",
                "severity": "Medium",
                "finding": (
                    f"CPU utilization reached "
                    f"{cpu_max}%."
                ),
                "confidence": 0.80,
                "evidence": (
                    "CloudWatch CPUUtilization maximum."
                ),
                "recommendation": (
                    "Inspect running processes, resize "
                    "the instance or scale horizontally."
                ),
            }
        )

    instance_failed = (
        metrics.get(
            "StatusCheckFailed_Instance",
            {},
        ).get("maximum")
    )

    if (
        instance_failed is not None
        and instance_failed >= 1
    ):
        findings.append(
            {
                "category": (
                    "Instance status failure"
                ),
                "severity": "High",
                "finding": (
                    "The instance-level EC2 status check "
                    "failed."
                ),
                "confidence": 0.92,
                "evidence": (
                    "CloudWatch "
                    "StatusCheckFailed_Instance was "
                    "at least 1."
                ),
                "recommendation": (
                    "Inspect operating-system logs, disk, "
                    "memory, networking and application "
                    "health."
                ),
            }
        )

    system_failed = (
        metrics.get(
            "StatusCheckFailed_System",
            {},
        ).get("maximum")
    )

    if (
        system_failed is not None
        and system_failed >= 1
    ):
        findings.append(
            {
                "category": (
                    "AWS host status failure"
                ),
                "severity": "High",
                "finding": (
                    "The underlying AWS host status "
                    "check failed."
                ),
                "confidence": 0.92,
                "evidence": (
                    "CloudWatch "
                    "StatusCheckFailed_System was "
                    "at least 1."
                ),
                "recommendation": (
                    "Stop and start the instance or replace "
                    "it through an Auto Scaling Group."
                ),
            }
        )

    # -----------------------------------------------------
    # Network configuration changes
    # -----------------------------------------------------

    network_events = [
        event
        for event in events
        if event.get("event_name")
        in {
            "AuthorizeSecurityGroupIngress",
            "RevokeSecurityGroupIngress",
            "AuthorizeSecurityGroupEgress",
            "RevokeSecurityGroupEgress",
            "ModifySecurityGroupRules",
            "CreateRoute",
            "ReplaceRoute",
            "DeleteRoute",
            "ModifyNetworkInterfaceAttribute",
            "AttachNetworkInterface",
            "DetachNetworkInterface",
        }
    ]

    if network_events:
        network_events = _sort_events(
            network_events
        )

        latest_network_event = (
            network_events[0]
        )

        findings.append(
            {
                "category": (
                    "Network configuration drift"
                ),
                "severity": "Medium",
                "finding": (
                    "Recent network-related AWS changes "
                    "were detected."
                ),
                "confidence": 0.78,
                "evidence": (
                    f"{len(network_events)} relevant "
                    f"CloudTrail network events were found. "
                    f"The latest was "
                    f"{latest_network_event.get('event_name')} "
                    f"at "
                    f"{latest_network_event.get('event_time')}."
                ),
                "recommendation": (
                    "Review security groups, route tables, "
                    "network interfaces and the initiating "
                    "identity."
                ),
            }
        )

    if not findings:
        findings.append(
            {
                "category": "No strong signal",
                "severity": "Low",
                "finding": (
                    "No direct infrastructure failure "
                    "was detected."
                ),
                "confidence": 0.40,
                "evidence": (
                    "Available EC2 state, metrics and "
                    "CloudTrail evidence did not identify "
                    "a clear issue."
                ),
                "recommendation": (
                    "Add CloudWatch Agent metrics, "
                    "application logs and VPC Flow Logs."
                ),
            }
        )

    return findings