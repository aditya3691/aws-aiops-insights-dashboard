from typing import Any


def evaluate_rules(metrics: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not metrics:
        return []

    return [
        {
            "rule_id": "placeholder-metrics-pending",
            "severity": "info",
            "summary": "Metric collection is not wired yet.",
            "evidence_count": len(metrics),
        }
    ]
