from __future__ import annotations

import time
from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def list_log_groups(
    region: str,
    limit: int = 100,
) -> list[str]:
    """
    Return available CloudWatch log group names.
    """
    if not region:
        return []

    client = boto3.client(
        "logs",
        region_name=region,
    )

    log_groups: list[str] = []
    next_token: str | None = None

    try:
        while len(log_groups) < limit:
            request = {
                "limit": min(50, limit - len(log_groups)),
            }

            if next_token:
                request["nextToken"] = next_token

            response = client.describe_log_groups(
                **request
            )

            for group in response.get(
                "logGroups",
                [],
            ):
                name = group.get("logGroupName")

                if name:
                    log_groups.append(name)

            next_token = response.get("nextToken")

            if not next_token:
                break

        return sorted(log_groups)

    except (ClientError, BotoCoreError):
        return []


def query_log_feed(
    region: str,
    log_group_names: list[str],
    start_time: datetime,
    end_time: datetime,
    limit: int = 100,
) -> list[dict]:
    """
    Query CloudWatch Logs Insights for recent log records.
    """
    if not region or not log_group_names:
        return []

    client = boto3.client(
        "logs",
        region_name=region,
    )

    safe_limit = max(
        1,
        min(limit, 1000),
    )

    query_string = f"""
        fields @timestamp, @logStream, @message
        | sort @timestamp desc
        | limit {safe_limit}
    """

    try:
        response = client.start_query(
            logGroupNames=log_group_names[:50],
            startTime=int(start_time.timestamp()),
            endTime=int(end_time.timestamp()),
            queryString=query_string,
        )

        query_id = response["queryId"]

        for _ in range(30):
            result = client.get_query_results(
                queryId=query_id
            )

            status = result.get("status")

            if status == "Complete":
                return _normalize_results(
                    result.get("results", [])
                )

            if status in {
                "Failed",
                "Cancelled",
                "Timeout",
                "Unknown",
            }:
                return []

            time.sleep(1)

        try:
            client.stop_query(
                queryId=query_id
            )
        except Exception:
            pass

        return []

    except (ClientError, BotoCoreError):
        return []


def _normalize_results(
    raw_results: list,
) -> list[dict]:
    normalized: list[dict] = []

    for row in raw_results:
        values = {
            item.get("field"): item.get("value")
            for item in row
        }

        normalized.append(
            {
                "timestamp": (
                    values.get("@timestamp")
                    or "Unknown"
                ),
                "log_stream": (
                    values.get("@logStream")
                    or "Unknown"
                ),
                "message": (
                    values.get("@message")
                    or ""
                ),
            }
        )

    return normalized