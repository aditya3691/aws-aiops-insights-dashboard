from typing import Any


def calculate_health_score(metrics: list[dict[str, Any]]) -> int:
    if not metrics:
        return 100

    pending_count = sum(1 for metric in metrics if metric.get("status") == "Pending")
    score = 100 - (pending_count * 10)
    return max(score, 0)
