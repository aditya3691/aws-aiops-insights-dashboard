from __future__ import annotations

from typing import Any


ERROR_KEYWORDS = (
    "error",
    "exception",
    "failed",
    "failure",
    "timeout",
    "timed out",
    "denied",
    "unauthorized",
    "unhealthy",
    "critical",
    "panic",
    "out of memory",
    "oom",
    "disk full",
    "connection refused",
    "connection reset",
    "unreachable",
)


def _serialize_value(
    value: Any,
) -> Any:
    if isinstance(value, dict):
        return {
            str(key): _serialize_value(item)
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [
            _serialize_value(item)
            for item in value
        ]

    if isinstance(value, tuple):
        return [
            _serialize_value(item)
            for item in value
        ]

    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return str(value)

    return value


def filter_relevant_logs(
    logs: list[dict],
    limit: int = 200,
) -> list[dict]:
    """
    Keep error-oriented logs for AI analysis.

    If no error-oriented records exist, include the newest records
    so the AI still has operational context.
    """
    relevant_logs = []

    for log in logs:
        message = str(
            log.get("message", "")
        ).lower()

        if any(
            keyword in message
            for keyword in ERROR_KEYWORDS
        ):
            relevant_logs.append(log)

    if not relevant_logs:
        relevant_logs = logs[:50]

    return relevant_logs[:limit]


def build_ai_feed(
    dashboard_data: dict,
    logs: list[dict],
) -> dict:
    """
    Build the curated feed sent to OpenRouter.

    Raw historical datapoints are summarized rather than sending
    every metric observation to the model.
    """
    metrics = (
        dashboard_data.get("metrics")
        or {}
    )

    metric_summary = {}

    for metric_name, metric_data in metrics.items():
        metric_data = metric_data or {}
        datapoints = metric_data.get(
            "datapoints"
        ) or []

        latest_value = None

        if datapoints:
            latest_point = datapoints[-1]

            latest_value = (
                latest_point.get("Average")
                or latest_point.get("Maximum")
                or latest_point.get("Minimum")
            )

        metric_summary[metric_name] = {
            "average": metric_data.get("average"),
            "maximum": metric_data.get("maximum"),
            "minimum": metric_data.get("minimum"),
            "latest": latest_value,
            "datapoint_count": len(datapoints),
            "collector_error": metric_data.get("error"),
        }

    feed = {
        "feed_metadata": {
            "region": dashboard_data.get("region"),
            "instance_id": dashboard_data.get(
                "instance_id"
            ),
            "last_refreshed": dashboard_data.get(
                "last_refreshed"
            ),
            "metric_history_start": dashboard_data.get(
                "metric_start_time"
            ),
            "cloudtrail_history_start": dashboard_data.get(
                "cloudtrail_start_time"
            ),
            "feed_type": (
                "Live dashboard telemetry and historical summary"
            ),
        },
        "resource": (
            dashboard_data.get("instance")
            or {}
        ),
        "health_assessment": (
            dashboard_data.get("health")
            or {}
        ),
        "metric_summary": metric_summary,
        "recent_change_events": (
            dashboard_data.get("events")
            or []
        )[:100],
        "rule_based_findings": (
            dashboard_data.get("findings")
            or []
        ),
        "relevant_logs": filter_relevant_logs(
            logs=logs,
            limit=200,
        ),
        "limitations": [
            "The AI receives summarized metrics rather than every raw datapoint.",
            "Only selected CloudWatch log groups are included.",
            "CloudTrail LookupEvents history is limited by AWS.",
            "The model must not claim facts not present in this feed.",
        ],
    }

    return _serialize_value(feed)