from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _serialize_value(value: Any) -> Any:
    """
    Convert values such as datetime objects into JSON-safe data.
    """
    if isinstance(value, datetime):
        return value.isoformat()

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

    return value


def _build_metric_summary(metrics: dict) -> dict:
    """
    Reduce raw CloudWatch datapoints to a compact summary for AI.
    Sending every datapoint increases cost without improving RCA quality.
    """
    summary = {}

    for metric_name, metric_data in metrics.items():
        metric_data = metric_data or {}

        summary[metric_name] = {
            "average": metric_data.get("average"),
            "maximum": metric_data.get("maximum"),
            "minimum": metric_data.get("minimum"),
            "error": metric_data.get("error"),
            "datapoint_count": len(
                metric_data.get("datapoints") or []
            ),
        }

    return summary


def build_evidence_package(
    instance: dict,
    metrics: dict,
    events: list,
    health: dict,
    findings: list,
    region: str,
    start_time: str,
    end_time: str,
) -> dict:
    """
    Build the evidence payload that will be sent to the AI model.
    """
    package = {
        "analysis_metadata": {
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "region": region,
            "analysis_start_time": start_time,
            "analysis_end_time": end_time,
            "evidence_scope": [
                "EC2 resource metadata",
                "CloudWatch EC2 metrics",
                "CloudTrail infrastructure changes",
                "rule-based health assessment",
            ],
        },
        "resource_context": instance or {},
        "metrics_summary": _build_metric_summary(
            metrics or {}
        ),
        "recent_change_events": (
            events[:20]
            if events
            else []
        ),
        "health_assessment": health or {},
        "rule_based_findings": findings or [],
        "evidence_limitations": [
            "Memory and disk metrics may be unavailable unless the CloudWatch Agent is installed.",
            "Application logs are not included in the current phase.",
            "VPC Flow Logs are not included in the current phase.",
            "The AI must not claim a confirmed root cause when evidence is incomplete.",
        ],
    }

    return _serialize_value(package)