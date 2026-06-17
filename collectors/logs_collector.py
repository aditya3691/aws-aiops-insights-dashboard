from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
)


def _aws_error_message(error: ClientError) -> str:
    aws_error = error.response.get("Error", {})
    code = aws_error.get("Code", "AWS error")
    message = aws_error.get("Message", str(error))
    return f"{code}: {message}"


def _timestamp_ms_to_iso(
    value: int | None,
) -> str:
    if value is None:
        return "Unknown"

    try:
        return datetime.fromtimestamp(
            value / 1000,
            tz=timezone.utc,
        ).isoformat()

    except (
        TypeError,
        ValueError,
        OSError,
    ):
        return str(value)


def list_log_groups(
    region: str,
    limit: int = 200,
) -> dict[str, Any]:
    """
    List CloudWatch log groups in the selected Region.
    """
    if not region:
        return {
            "log_groups": [],
            "error": "AWS Region is required.",
        }

    try:
        client = boto3.client(
            "logs",
            region_name=region,
        )

        paginator = client.get_paginator(
            "describe_log_groups"
        )

        log_groups: list[str] = []

        pages = paginator.paginate(
            PaginationConfig={
                "MaxItems": limit,
                "PageSize": 50,
            }
        )

        for page in pages:
            for group in page.get(
                "logGroups",
                [],
            ):
                group_name = group.get(
                    "logGroupName"
                )

                if group_name:
                    log_groups.append(
                        str(group_name)
                    )

        return {
            "log_groups": sorted(
                set(log_groups)
            ),
            "error": None,
        }

    except NoCredentialsError:
        return {
            "log_groups": [],
            "error": (
                "AWS credentials were not found."
            ),
        }

    except PartialCredentialsError:
        return {
            "log_groups": [],
            "error": (
                "AWS credentials are incomplete."
            ),
        }

    except ClientError as error:
        return {
            "log_groups": [],
            "error": _aws_error_message(
                error
            ),
        }

    except BotoCoreError as error:
        return {
            "log_groups": [],
            "error": str(error),
        }

    except Exception as error:
        return {
            "log_groups": [],
            "error": (
                "Unexpected CloudWatch log-group "
                f"error: {error}"
            ),
        }


def list_log_streams(
    region: str,
    log_group_name: str,
    limit: int = 100,
) -> dict[str, Any]:
    """
    List recent log streams for diagnostics.
    """
    if not region:
        return {
            "log_streams": [],
            "error": "AWS Region is required.",
        }

    if not log_group_name:
        return {
            "log_streams": [],
            "error": (
                "Log group name is required."
            ),
        }

    try:
        client = boto3.client(
            "logs",
            region_name=region,
        )

        paginator = client.get_paginator(
            "describe_log_streams"
        )

        log_streams: list[
            dict[str, Any]
        ] = []

        pages = paginator.paginate(
            logGroupName=log_group_name,
            orderBy="LastEventTime",
            descending=True,
            PaginationConfig={
                "MaxItems": limit,
                "PageSize": min(
                    limit,
                    50,
                ),
            },
        )

        for page in pages:
            for stream in page.get(
                "logStreams",
                [],
            ):
                log_streams.append(
                    {
                        "log_stream_name": (
                            stream.get(
                                "logStreamName",
                                "Unknown",
                            )
                        ),
                        "creation_time": (
                            _timestamp_ms_to_iso(
                                stream.get(
                                    "creationTime"
                                )
                            )
                        ),
                        "first_event_time": (
                            _timestamp_ms_to_iso(
                                stream.get(
                                    "firstEventTimestamp"
                                )
                            )
                        ),
                        "last_event_time": (
                            _timestamp_ms_to_iso(
                                stream.get(
                                    "lastEventTimestamp"
                                )
                            )
                        ),
                        "last_ingestion_time": (
                            _timestamp_ms_to_iso(
                                stream.get(
                                    "lastIngestionTime"
                                )
                            )
                        ),
                        "stored_bytes": (
                            stream.get(
                                "storedBytes",
                                0,
                            )
                        ),
                    }
                )

        return {
            "log_streams": log_streams,
            "error": None,
        }

    except ClientError as error:
        return {
            "log_streams": [],
            "error": _aws_error_message(
                error
            ),
        }

    except Exception as error:
        return {
            "log_streams": [],
            "error": (
                "Unexpected CloudWatch log-stream "
                f"error: {error}"
            ),
        }


def query_log_feed(
    region: str,
    log_group_names: list[str],
    start_time: datetime,
    end_time: datetime,
    limit: int = 500,
) -> dict[str, Any]:
    """
    Retrieve actual CloudWatch log events across all streams
    in the selected log groups using FilterLogEvents.
    """
    if not region:
        return {
            "logs": [],
            "error": "AWS Region is required.",
            "query_status": "Failed",
            "log_count": 0,
            "group_summaries": [],
        }

    clean_groups = [
        group.strip()
        for group in log_group_names
        if group and group.strip()
    ]

    if not clean_groups:
        return {
            "logs": [],
            "error": (
                "Select at least one CloudWatch "
                "log group."
            ),
            "query_status": "NotStarted",
            "log_count": 0,
            "group_summaries": [],
        }

    if start_time.tzinfo is None:
        start_time = start_time.replace(
            tzinfo=timezone.utc
        )

    if end_time.tzinfo is None:
        end_time = end_time.replace(
            tzinfo=timezone.utc
        )

    start_time_ms = int(
        start_time.timestamp() * 1000
    )

    end_time_ms = int(
        end_time.timestamp() * 1000
    )

    if start_time_ms >= end_time_ms:
        return {
            "logs": [],
            "error": (
                "The log query start time must "
                "be earlier than the end time."
            ),
            "query_status": "Failed",
            "log_count": 0,
            "group_summaries": [],
        }

    try:
        client = boto3.client(
            "logs",
            region_name=region,
        )

        collected_logs: list[
            dict[str, Any]
        ] = []

        group_errors: list[str] = []
        group_summaries: list[
            dict[str, Any]
        ] = []

        per_group_limit = max(
            1,
            limit // len(clean_groups),
        )

        for log_group_name in clean_groups:
            group_count = 0

            try:
                paginator = client.get_paginator(
                    "filter_log_events"
                )

                pages = paginator.paginate(
                    logGroupName=(
                        log_group_name
                    ),
                    startTime=start_time_ms,
                    endTime=end_time_ms,
                    interleaved=True,
                    PaginationConfig={
                        "MaxItems": (
                            per_group_limit
                        ),
                        "PageSize": min(
                            max(
                                per_group_limit,
                                1,
                            ),
                            10000,
                        ),
                    },
                )

                for page in pages:
                    for event in page.get(
                        "events",
                        [],
                    ):
                        collected_logs.append(
                            {
                                "timestamp": (
                                    _timestamp_ms_to_iso(
                                        event.get(
                                            "timestamp"
                                        )
                                    )
                                ),
                                "ingestion_time": (
                                    _timestamp_ms_to_iso(
                                        event.get(
                                            "ingestionTime"
                                        )
                                    )
                                ),
                                "log_group": (
                                    log_group_name
                                ),
                                "log_stream": (
                                    event.get(
                                        "logStreamName",
                                        "Unknown",
                                    )
                                ),
                                "message": (
                                    event.get(
                                        "message",
                                        "",
                                    )
                                ),
                                "event_id": (
                                    event.get(
                                        "eventId",
                                        "",
                                    )
                                ),
                            }
                        )

                        group_count += 1

                        if (
                            group_count
                            >= per_group_limit
                        ):
                            break

                    if (
                        group_count
                        >= per_group_limit
                    ):
                        break

                group_summaries.append(
                    {
                        "log_group": (
                            log_group_name
                        ),
                        "events_returned": (
                            group_count
                        ),
                        "status": "Complete",
                    }
                )

            except ClientError as error:
                message = _aws_error_message(
                    error
                )

                group_errors.append(
                    f"{log_group_name}: "
                    f"{message}"
                )

                group_summaries.append(
                    {
                        "log_group": (
                            log_group_name
                        ),
                        "events_returned": 0,
                        "status": "Failed",
                        "error": message,
                    }
                )

        collected_logs.sort(
            key=lambda item: (
                item.get("timestamp")
                or ""
            ),
            reverse=True,
        )

        collected_logs = (
            collected_logs[:limit]
        )

        if (
            group_errors
            and not collected_logs
        ):
            query_status = "Failed"

        elif group_errors:
            query_status = "Partial"

        else:
            query_status = "Complete"

        return {
            "logs": collected_logs,
            "error": (
                " | ".join(group_errors)
                if group_errors
                else None
            ),
            "query_status": query_status,
            "log_count": len(
                collected_logs
            ),
            "group_summaries": (
                group_summaries
            ),
        }

    except NoCredentialsError:
        return {
            "logs": [],
            "error": (
                "AWS credentials were not found."
            ),
            "query_status": "Failed",
            "log_count": 0,
            "group_summaries": [],
        }

    except PartialCredentialsError:
        return {
            "logs": [],
            "error": (
                "AWS credentials are incomplete."
            ),
            "query_status": "Failed",
            "log_count": 0,
            "group_summaries": [],
        }

    except ClientError as error:
        return {
            "logs": [],
            "error": _aws_error_message(
                error
            ),
            "query_status": "Failed",
            "log_count": 0,
            "group_summaries": [],
        }

    except BotoCoreError as error:
        return {
            "logs": [],
            "error": str(error),
            "query_status": "Failed",
            "log_count": 0,
            "group_summaries": [],
        }

    except Exception as error:
        return {
            "logs": [],
            "error": (
                "Unexpected CloudWatch Logs "
                f"error: {error}"
            ),
            "query_status": "Failed",
            "log_count": 0,
            "group_summaries": [],
        }