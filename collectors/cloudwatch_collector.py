from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError


EC2_METRICS = [
    "CPUUtilization",
    "NetworkIn",
    "NetworkOut",
    "StatusCheckFailed",
    "StatusCheckFailed_Instance",
    "StatusCheckFailed_System",
]


def get_metric_statistics(
    instance_id: str,
    region: str,
    metric_name: str,
    start_time: datetime,
    end_time: datetime,
    period: int = 3600,
) -> dict:
    try:
        cloudwatch = boto3.client(
            "cloudwatch",
            region_name=region,
        )

        response = cloudwatch.get_metric_statistics(
            Namespace="AWS/EC2",
            MetricName=metric_name,
            Dimensions=[
                {
                    "Name": "InstanceId",
                    "Value": instance_id,
                }
            ],
            StartTime=start_time,
            EndTime=end_time,
            Period=period,
            Statistics=["Average", "Maximum", "Minimum"],
        )

        datapoints = sorted(
            response.get("Datapoints", []),
            key=lambda item: item["Timestamp"],
        )

        averages = [
            point["Average"]
            for point in datapoints
            if "Average" in point
        ]

        maximums = [
            point["Maximum"]
            for point in datapoints
            if "Maximum" in point
        ]

        minimums = [
            point["Minimum"]
            for point in datapoints
            if "Minimum" in point
        ]

        return {
            "metric_name": metric_name,
            "average": (
                round(sum(averages) / len(averages), 2)
                if averages
                else None
            ),
            "maximum": (
                round(max(maximums), 2)
                if maximums
                else None
            ),
            "minimum": (
                round(min(minimums), 2)
                if minimums
                else None
            ),
            "datapoints": datapoints,
        }

    except (ClientError, BotoCoreError) as error:
        return {
            "metric_name": metric_name,
            "error": str(error),
            "datapoints": [],
        }


def get_ec2_core_metrics(
    instance_id: str,
    region: str,
    start_time: datetime,
    end_time: datetime,
) -> dict:
    return {
        metric_name: get_metric_statistics(
            instance_id=instance_id,
            region=region,
            metric_name=metric_name,
            start_time=start_time,
            end_time=end_time,
        )
        for metric_name in EC2_METRICS
    }