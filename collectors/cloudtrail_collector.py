from datetime import datetime
from typing import Any

import boto3
from botocore.exceptions import ClientError


INFRA_EVENT_NAMES = (
    "StartInstances",
    "StopInstances",
    "RebootInstances",
    "TerminateInstances",
    "AuthorizeSecurityGroupIngress",
    "RevokeSecurityGroupIngress",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupEgress",
    "CreateRoute",
    "ReplaceRoute",
    "DeleteRoute",
    "RunInstances",
    "ModifyInstanceAttribute",
    "ModifyNetworkInterfaceAttribute",
)


def _event_sort_key(event: dict[str, Any]) -> float:
    event_time = event.get("EventTime")
    if isinstance(event_time, datetime):
        return event_time.timestamp()
    return 0.0


def _serialize_event(event: dict[str, Any]) -> dict[str, Any]:
    event_time = event.get("EventTime")

    return {
        "event_name": event.get("EventName"),
        "event_time": event_time.isoformat()
        if isinstance(event_time, datetime)
        else event_time,
        "username": event.get("Username"),
        "resources": event.get("Resources", []),
        "event_id": event.get("EventId"),
    }


def lookup_infra_events(
    region: str,
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    if not region or not region.strip():
        return []

    try:
        cloudtrail_client = boto3.client("cloudtrail", region_name=region.strip())
    except ClientError:
        return []

    events: list[dict[str, Any]] = []

    for event_name in INFRA_EVENT_NAMES:
        lookup_args: dict[str, Any] = {
            "LookupAttributes": [
                {
                    "AttributeKey": "EventName",
                    "AttributeValue": event_name,
                }
            ],
            "StartTime": start_time,
            "EndTime": end_time,
            "MaxResults": 50,
        }

        while True:
            try:
                response = cloudtrail_client.lookup_events(**lookup_args)
            except ClientError:
                break

            events.extend(response.get("Events", []))

            next_token = response.get("NextToken")
            if not next_token:
                break

            lookup_args["NextToken"] = next_token

    events.sort(key=_event_sort_key, reverse=True)
    return [_serialize_event(event) for event in events]


def collect_cloudtrail_events(
    region_name: str,
    instance_id: str,
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    return [
        {
            "region": region_name,
            "instance_id": instance_id,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "events": lookup_infra_events(region_name, start_time, end_time),
        }
    ]
