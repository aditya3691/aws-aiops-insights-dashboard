from typing import Any


def build_evidence_bundle(
    instance_id: str,
    region: str,
    lookback_window_hours: int,
    metrics: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "instance_id": instance_id,
        "region": region,
        "lookback_window_hours": lookback_window_hours,
        "metrics": metrics,
        "findings": findings,
    }
