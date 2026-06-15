from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
)


IMPORTANT_EVENT_NAMES = {
    # EC2 lifecycle
    "RunInstances",
    "StartInstances",
    "StopInstances",
    "RebootInstances",
    "TerminateInstances",
    "ModifyInstanceAttribute",
    "CreateTags",
    "DeleteTags",

    # IAM profile changes
    "AssociateIamInstanceProfile",
    "ReplaceIamInstanceProfileAssociation",
    "DisassociateIamInstanceProfile",

    # Security groups
    "AuthorizeSecurityGroupIngress",
    "RevokeSecurityGroupIngress",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupEgress",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
    "ModifySecurityGroupRules",

    # Network interfaces
    "CreateNetworkInterface",
    "AttachNetworkInterface",
    "DetachNetworkInterface",
    "DeleteNetworkInterface",
    "ModifyNetworkInterfaceAttribute",

    # Routes
    "CreateRoute",
    "ReplaceRoute",
    "DeleteRoute",
    "AssociateRouteTable",
    "DisassociateRouteTable",
    "ReplaceRouteTableAssociation",
    "CreateRouteTable",
    "DeleteRouteTable",

    # VPC and subnet changes
    "CreateSubnet",
    "DeleteSubnet",
    "ModifySubnetAttribute",
    "CreateVpc",
    "DeleteVpc",
    "ModifyVpcAttribute",

    # Load balancer changes
    "RegisterTargets",
    "DeregisterTargets",
    "ModifyTargetGroup",
    "ModifyLoadBalancerAttributes",

    # Systems Manager
    "SendCommand",
    "StartAutomationExecution",
}


LIFECYCLE_EVENT_NAMES = [
    "RunInstances",
    "StartInstances",
    "StopInstances",
    "RebootInstances",
    "TerminateInstances",
]


def _safe_json_loads(
    value: str | None,
) -> dict[str, Any]:
    if not value:
        return {}

    try:
        parsed = json.loads(value)

        return parsed if isinstance(parsed, dict) else {}

    except (json.JSONDecodeError, TypeError):
        return {}


def _serialize_datetime(
    value: Any,
) -> str:
    if value is None:
        return "Unknown"

    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return str(value)

    return str(value)


def _normalize_resources(
    resources: list[dict] | None,
) -> list[dict[str, str]]:
    normalized: list[dict[str, str]] = []

    for resource in resources or []:
        normalized.append(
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

    return normalized


def _extract_instance_ids(
    cloudtrail_record: dict[str, Any],
) -> list[str]:
    """
    Extract EC2 instance IDs from common CloudTrail request and
    response structures.
    """
    instance_ids: set[str] = set()

    request_parameters = (
        cloudtrail_record.get("requestParameters")
        or {}
    )

    response_elements = (
        cloudtrail_record.get("responseElements")
        or {}
    )

    # StartInstances, StopInstances, RebootInstances,
    # TerminateInstances.
    request_items = (
        request_parameters
        .get("instancesSet", {})
        .get("items", [])
        or []
    )

    for item in request_items:
        if not isinstance(item, dict):
            continue

        instance_id = (
            item.get("instanceId")
            or item.get("instanceID")
        )

        if instance_id:
            instance_ids.add(str(instance_id))

    # Operations that use instanceId directly.
    direct_instance_id = request_parameters.get(
        "instanceId"
    )

    if direct_instance_id:
        instance_ids.add(
            str(direct_instance_id)
        )

    # RunInstances response.
    if isinstance(response_elements, dict):
        response_items = (
            response_elements
            .get("instancesSet", {})
            .get("items", [])
            or []
        )

        for item in response_items:
            if not isinstance(item, dict):
                continue

            instance_id = item.get("instanceId")

            if instance_id:
                instance_ids.add(
                    str(instance_id)
                )

    return sorted(instance_ids)


def _extract_username(
    event: dict[str, Any],
    cloudtrail_record: dict[str, Any],
) -> str:
    user_identity = (
        cloudtrail_record.get("userIdentity")
        or {}
    )

    session_context = (
        user_identity
        .get("sessionContext", {})
        .get("sessionIssuer", {})
    )

    return (
        event.get("Username")
        or user_identity.get("userName")
        or session_context.get("userName")
        or user_identity.get("arn")
        or session_context.get("arn")
        or "Unknown"
    )


def _normalize_event(
    event: dict[str, Any],
    instance_id: str | None = None,
) -> dict[str, Any]:
    cloudtrail_record = _safe_json_loads(
        event.get("CloudTrailEvent")
    )

    referenced_instance_ids = _extract_instance_ids(
        cloudtrail_record
    )

    top_level_resource_names = [
        str(resource.get("ResourceName", ""))
        for resource in (
            event.get("Resources")
            or []
        )
    ]

    is_instance_related = bool(
        instance_id
        and (
            instance_id in referenced_instance_ids
            or instance_id in top_level_resource_names
            or instance_id in json.dumps(
                cloudtrail_record,
                default=str,
            )
        )
    )

    event_name = (
        event.get("EventName")
        or "Unknown"
    )

    return {
        "event_id": (
            event.get("EventId")
            or "Unknown"
        ),
        "event_name": event_name,
        "event_time": _serialize_datetime(
            event.get("EventTime")
        ),
        "username": _extract_username(
            event,
            cloudtrail_record,
        ),
        "event_source": (
            cloudtrail_record.get("eventSource")
            or "Unknown"
        ),
        "source_ip": (
            cloudtrail_record.get(
                "sourceIPAddress"
            )
            or "Unknown"
        ),
        "user_agent": (
            cloudtrail_record.get("userAgent")
            or "Unknown"
        ),
        "resources": _normalize_resources(
            event.get("Resources")
        ),
        "referenced_instance_ids": (
            referenced_instance_ids
        ),
        "is_instance_related": (
            is_instance_related
        ),
        "is_operationally_important": (
            event_name in IMPORTANT_EVENT_NAMES
        ),
        "error_code": (
            cloudtrail_record.get("errorCode")
            or ""
        ),
        "error_message": (
            cloudtrail_record.get(
                "errorMessage"
            )
            or ""
        ),
        "request_parameters": (
            cloudtrail_record.get(
                "requestParameters"
            )
            or {}
        ),
        "response_elements": (
            cloudtrail_record.get(
                "responseElements"
            )
        ),
    }


def lookup_infra_events(
    region: str,
    start_time: datetime,
    end_time: datetime,
    instance_id: str | None = None,
    max_events: int = 500,
) -> dict[str, Any]:
    """
    Retrieve general CloudTrail management events in a Region.
    """
    if not region:
        return {
            "events": [],
            "error": "AWS Region is required.",
            "region": region,
            "event_count": 0,
        }

    try:
        client = boto3.client(
            "cloudtrail",
            region_name=region,
        )

        paginator = client.get_paginator(
            "lookup_events"
        )

        events: list[dict[str, Any]] = []

        pages = paginator.paginate(
            StartTime=start_time,
            EndTime=end_time,
            PaginationConfig={
                "MaxItems": max_events,
                "PageSize": 50,
            },
        )

        for page in pages:
            for event in page.get("Events", []):
                events.append(
                    _normalize_event(
                        event=event,
                        instance_id=instance_id,
                    )
                )

        events.sort(
            key=lambda item: (
                item.get("event_time")
                or ""
            ),
            reverse=True,
        )

        return {
            "events": events,
            "error": None,
            "region": region,
            "event_count": len(events),
        }

    except NoCredentialsError:
        return {
            "events": [],
            "error": (
                "AWS credentials were not found."
            ),
            "region": region,
            "event_count": 0,
        }

    except PartialCredentialsError:
        return {
            "events": [],
            "error": (
                "AWS credentials are incomplete."
            ),
            "region": region,
            "event_count": 0,
        }

    except ClientError as error:
        aws_error = error.response.get(
            "Error",
            {},
        )

        return {
            "events": [],
            "error": (
                f"{aws_error.get('Code', 'AWS error')}: "
                f"{aws_error.get('Message', str(error))}"
            ),
            "region": region,
            "event_count": 0,
        }

    except BotoCoreError as error:
        return {
            "events": [],
            "error": str(error),
            "region": region,
            "event_count": 0,
        }

    except Exception as error:
        return {
            "events": [],
            "error": (
                f"Unexpected CloudTrail error: "
                f"{error}"
            ),
            "region": region,
            "event_count": 0,
        }


def lookup_instance_lifecycle_events(
    region: str,
    start_time: datetime,
    end_time: datetime,
    instance_id: str,
) -> dict[str, Any]:
    """
    Explicitly query EC2 lifecycle API events and retain only
    records that reference the selected EC2 instance.
    """
    if not region:
        return {
            "events": [],
            "error": "AWS Region is required.",
        }

    if not instance_id:
        return {
            "events": [],
            "error": "EC2 instance ID is required.",
        }

    try:
        client = boto3.client(
            "cloudtrail",
            region_name=region,
        )

        lifecycle_events: list[dict[str, Any]] = []

        for event_name in LIFECYCLE_EVENT_NAMES:
            paginator = client.get_paginator(
                "lookup_events"
            )

            pages = paginator.paginate(
                LookupAttributes=[
                    {
                        "AttributeKey": "EventName",
                        "AttributeValue": event_name,
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                PaginationConfig={
                    "PageSize": 50,
                    "MaxItems": 500,
                },
            )

            for page in pages:
                for event in page.get(
                    "Events",
                    [],
                ):
                    normalized_event = (
                        _normalize_event(
                            event=event,
                            instance_id=instance_id,
                        )
                    )

                    referenced_instance_ids = (
                        normalized_event.get(
                            "referenced_instance_ids"
                        )
                        or []
                    )

                    resource_names = [
                        resource.get(
                            "resource_name"
                        )
                        for resource in (
                            normalized_event.get(
                                "resources"
                            )
                            or []
                        )
                    ]

                    is_match = (
                        instance_id
                        in referenced_instance_ids
                        or instance_id
                        in resource_names
                        or normalized_event.get(
                            "is_instance_related",
                            False,
                        )
                    )

                    if not is_match:
                        continue

                    normalized_event[
                        "is_instance_related"
                    ] = True

                    normalized_event[
                        "is_operationally_important"
                    ] = True

                    lifecycle_events.append(
                        normalized_event
                    )

        deduplicated = {
            event.get("event_id"): event
            for event in lifecycle_events
            if event.get("event_id")
        }

        result = list(
            deduplicated.values()
        )

        result.sort(
            key=lambda item: (
                item.get("event_time")
                or ""
            ),
            reverse=True,
        )

        return {
            "events": result,
            "error": None,
        }

    except ClientError as error:
        aws_error = error.response.get(
            "Error",
            {},
        )

        return {
            "events": [],
            "error": (
                f"{aws_error.get('Code', 'AWS error')}: "
                f"{aws_error.get('Message', str(error))}"
            ),
        }

    except BotoCoreError as error:
        return {
            "events": [],
            "error": str(error),
        }

    except Exception as error:
        return {
            "events": [],
            "error": (
                "Unexpected lifecycle query error: "
                f"{error}"
            ),
        }