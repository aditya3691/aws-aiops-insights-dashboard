from datetime import datetime
from typing import Any


def collect_cloudwatch_metrics(
    region_name: str,
    instance_id: str,
    start_time: datetime,
    end_time: datetime,
) -> list[dict[str, Any]]:
    return [
        {
            "region": region_name,
            "instance_id": instance_id,
            "metric_name": "CPUUtilization",
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "datapoints": [],
            "message": "CloudWatch collection is not implemented yet.",
        }
    ]
