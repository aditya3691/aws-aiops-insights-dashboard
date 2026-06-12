import boto3
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()


def get_metric_statistics(
    instance_id: str,
    region: str,
    metric_name: str,
    start_time: datetime,
    end_time: datetime,
    namespace: str = "AWS/EC2",
    statistic: str = "Average",
    period: int = 300
) -> dict:
    cloudwatch = boto3.client("cloudwatch", region_name=region)

    response = cloudwatch.get_metric_statistics(
        Namespace=namespace,
        MetricName=metric_name,
        Dimensions=[
            {"Name": "InstanceId", "Value": instance_id}
        ],
        StartTime=start_time,
        EndTime=end_time,
        Period=period,
        Statistics=[statistic]
    )

    datapoints = sorted(
        response.get("Datapoints", []),
        key=lambda x: x["Timestamp"]
    )

    values = [point[statistic] for point in datapoints if statistic in point]

    return {
        "metric": metric_name,
        "average": round(sum(values) / len(values), 2) if values else None,
        "max": round(max(values), 2) if values else None,
        "min": round(min(values), 2) if values else None,
        "datapoints": datapoints
    }


def get_ec2_core_metrics(instance_id, region, start_time, end_time):
    metric_names = [
        "CPUUtilization",
        "NetworkIn",
        "NetworkOut",
        "StatusCheckFailed",
        "StatusCheckFailed_Instance",
        "StatusCheckFailed_System"
    ]

    return {
        metric: get_metric_statistics(
            instance_id=instance_id,
            region=region,
            metric_name=metric,
            start_time=start_time,
            end_time=end_time
        )
        for metric in metric_names
    }