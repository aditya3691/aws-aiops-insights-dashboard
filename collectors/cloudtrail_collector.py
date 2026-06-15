from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError


RELEVANT_EVENTS = {
    "StartInstances",
    "StopInstances",
    "RebootInstances",
    "TerminateInstances",
    "RunInstances",
    "ModifyInstanceAttribute",
    "AuthorizeSecurityGroupIngress",
    "RevokeSecurityGroupIngress",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupEgress",
    "CreateRoute",
    "ReplaceRoute",
    "DeleteRoute",
    "ModifyNetworkInterfaceAttribute",
}


def lookup_infra_events(
    region: str,
    start_time: datetime,
    end_time: datetime,
    instance_id: str | None = None,
) -> list[dict]:
    """
    Retrieve infrastructure-related CloudTrail events.

    Timestamps are converted to ISO strings to avoid Pandas/PyArrow
    timezone serialization problems in Streamlit.
    """
    if not region:
        return []

    try:
        cloudtrail = boto3.client(
            "cloudtrail",
            region_name=region,
        )

        events: list[dict] = []

        paginator = cloudtrail.get_paginator("lookup_events")

        for page in paginator.paginate(
            StartTime=start_time,
            EndTime=end_time,
            PaginationConfig={
                "MaxItems": 100,
                "PageSize": 50,
            },
        ):
            for event in page.get("Events", []):
                event_name = event.get("EventName")

                if event_name not in RELEVANT_EVENTS:
                    continue

                resources = event.get("Resources") or []

                if instance_id:
                    resource_values = [
                        resource.get("ResourceName")
                        for resource in resources
                        if resource.get("ResourceName")
                    ]

                    network_events = {
                        "AuthorizeSecurityGroupIngress",
                        "RevokeSecurityGroupIngress",
                        "AuthorizeSecurityGroupEgress",
                        "RevokeSecurityGroupEgress",
                        "CreateRoute",
                        "ReplaceRoute",
                        "DeleteRoute",
                        "ModifyNetworkInterfaceAttribute",
                    }

                    if (
                        instance_id not in resource_values
                        and event_name not in network_events
                    ):
                        continue

                event_time = event.get("EventTime")

                if event_time is not None:
                    try:
                        event_time_value = event_time.isoformat()
                    except AttributeError:
                        event_time_value = str(event_time)
                else:
                    event_time_value = None

                normalized_resources = []

                for resource in resources:
                    normalized_resources.append(
                        {
                            "resource_type": (
                                resource.get("ResourceType")
                                or "Unknown"
                            ),
                            "resource_name": (
                                resource.get("ResourceName")
                                or "Unknown"
                            ),
                        }
                    )

                events.append(
                    {
                        "event_name": event_name or "Unknown",
                        "event_time": event_time_value,
                        "username": (
                            event.get("Username")
                            or "Unknown"
                        ),
                        "resources": normalized_resources,
                        "event_id": (
                            event.get("EventId")
                            or "Unknown"
                        ),
                    }
                )

        return sorted(
            events,
            key=lambda item: (
                item.get("event_time") or ""
            ),
            reverse=True,
        )

    except (ClientError, BotoCoreError):
        return []

    except Exception:
        return []