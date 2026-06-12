import boto3
from datetime import datetime
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()


def lookup_infra_events(region: str, start_time: datetime, end_time: datetime) -> list:
    cloudtrail = boto3.client("cloudtrail", region_name=region)

    event_names = [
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
        "ModifyNetworkInterfaceAttribute"
    ]

    events = []

    for event_name in event_names:
        try:
            response = cloudtrail.lookup_events(
                LookupAttributes=[
                    {
                        "AttributeKey": "EventName",
                        "AttributeValue": event_name
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                MaxResults=20
            )

            for event in response.get("Events", []):
                events.append({
                    "event_name": event.get("EventName"),
                    "event_time": str(event.get("EventTime")),
                    "username": event.get("Username"),
                    "resources": event.get("Resources", []),
                    "event_id": event.get("EventId")
                })

        except ClientError:
            continue

    return sorted(events, key=lambda x: x["event_time"], reverse=True)