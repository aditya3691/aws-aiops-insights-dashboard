from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st
from botocore.exceptions import BotoCoreError, ClientError

from ai.prompt_builder import build_rca_prompt
from collectors.cloudtrail_collector import lookup_infra_events
from rca.evidence_builder import build_evidence_bundle
from rca.health_score import calculate_health_score
from rca.rules_engine import evaluate_rules
from remediation.recommender import recommend_remediation


@dataclass(frozen=True)
class DashboardConfig:
    aws_region: str
    ec2_instance_id: str
    lookback_window_hours: int


def render_sidebar() -> DashboardConfig:
    st.sidebar.header("Inputs")
    aws_region = st.sidebar.text_input("AWS Region", value="us-east-1")
    ec2_instance_id = st.sidebar.text_input("EC2 Instance ID", value="")
    lookback_window_hours = st.sidebar.number_input(
        "Lookback Window",
        min_value=1,
        max_value=168,
        value=24,
        step=1,
        help="Hours of historical data to analyze.",
    )

    return DashboardConfig(
        aws_region=aws_region,
        ec2_instance_id=ec2_instance_id,
        lookback_window_hours=int(lookback_window_hours),
    )


def build_placeholder_cloudwatch_metrics(
    lookback_window_hours: int,
) -> list[dict[str, Any]]:
    end_time = datetime.now().replace(microsecond=0)
    start_time = end_time - timedelta(hours=lookback_window_hours)
    timestamps = pd.date_range(start=start_time, end=end_time, periods=12)
    metric_profiles = [
        {
            "metric_name": "CPUUtilization",
            "unit": "Percent",
            "values": [18, 22, 31, 46, 61, 54, 49, 58, 64, 44, 35, 28],
        },
        {
            "metric_name": "NetworkIn",
            "unit": "Bytes",
            "values": [
                850000,
                1200000,
                1800000,
                2600000,
                4100000,
                3800000,
                2900000,
                3400000,
                4500000,
                2400000,
                1600000,
                1100000,
            ],
        },
        {
            "metric_name": "StatusCheckFailed",
            "unit": "Count",
            "values": [0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0],
        },
    ]

    return [
        {
            "metric_name": metric["metric_name"],
            "unit": metric["unit"],
            "datapoints": [
                {
                    "timestamp": timestamps[index].to_pydatetime().isoformat(),
                    "value": value,
                }
                for index, value in enumerate(metric["values"])
            ],
        }
        for metric in metric_profiles
    ]


def build_metric_summary(metric_series: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []

    for metric in metric_series:
        values = [point["value"] for point in metric.get("datapoints", [])]
        rows.append(
            {
                "metric": metric.get("metric_name"),
                "status": "Pending",
                "average": round(sum(values) / len(values), 2) if values else None,
                "max": max(values) if values else None,
                "min": min(values) if values else None,
                "unit": metric.get("unit"),
            }
        )

    return pd.DataFrame(rows)


def fetch_recent_cloudtrail_events(
    region: str,
    lookback_window_hours: int,
) -> tuple[list[dict[str, Any]], str | None]:
    end_time = datetime.now().replace(microsecond=0)
    start_time = end_time - timedelta(hours=lookback_window_hours)

    try:
        return lookup_infra_events(region, start_time, end_time), None
    except (BotoCoreError, ClientError) as exc:
        return [], str(exc)


def format_cloudtrail_resources(resources: Any) -> str:
    if not isinstance(resources, list):
        return ""

    formatted_resources = []
    for resource in resources:
        if not isinstance(resource, dict):
            formatted_resources.append(str(resource))
            continue

        resource_type = resource.get("ResourceType") or resource.get("resourceType")
        resource_name = resource.get("ResourceName") or resource.get("resourceName")

        if resource_type and resource_name:
            formatted_resources.append(f"{resource_type}: {resource_name}")
        elif resource_name:
            formatted_resources.append(str(resource_name))
        elif resource_type:
            formatted_resources.append(str(resource_type))

    return ", ".join(formatted_resources)


def build_cloudtrail_events_table(events: list[dict[str, Any]]) -> pd.DataFrame:
    columns = ["Time", "Event", "User", "Resources", "Event ID"]
    rows = [
        {
            "Time": event.get("event_time"),
            "Event": event.get("event_name"),
            "User": event.get("username"),
            "Resources": format_cloudtrail_resources(event.get("resources")),
            "Event ID": event.get("event_id"),
        }
        for event in events
    ]

    table = pd.DataFrame(rows, columns=columns)
    if table.empty:
        return table

    table["Time"] = pd.to_datetime(table["Time"], format="ISO8601", errors="coerce")
    return table


def format_metric_value(value: float, unit: str | None) -> str:
    if unit == "Percent":
        return f"{value:.2f}%"
    if unit == "Bytes":
        if value >= 1_000_000:
            return f"{value / 1_000_000:.2f} MB"
        if value >= 1_000:
            return f"{value / 1_000:.2f} KB"
        return f"{value:.0f} B"
    if unit == "Count":
        return f"{value:.2f}"

    return f"{value:,.2f}"


def render_cloudwatch_metric_charts(metric_series: list[dict[str, Any]]) -> None:
    st.subheader("CloudWatch Metrics")

    for metric in metric_series:
        metric_name = metric.get("metric_name", "Metric")
        unit = metric.get("unit")
        datapoints = pd.DataFrame(metric.get("datapoints", []))

        if datapoints.empty:
            st.info(f"No datapoints available for {metric_name}.")
            continue

        datapoints["timestamp"] = pd.to_datetime(
            datapoints["timestamp"],
            format="ISO8601",
        )
        datapoints["value"] = pd.to_numeric(datapoints["value"], errors="coerce")
        datapoints = datapoints.dropna(subset=["timestamp", "value"]).sort_values(
            "timestamp"
        )

        if datapoints.empty:
            st.info(f"No valid datapoints available for {metric_name}.")
            continue

        average_value = datapoints["value"].mean()
        max_value = datapoints["value"].max()
        min_value = datapoints["value"].min()

        stat_columns = st.columns(3)
        stat_columns[0].metric("Average", format_metric_value(average_value, unit))
        stat_columns[1].metric("Max", format_metric_value(max_value, unit))
        stat_columns[2].metric("Min", format_metric_value(min_value, unit))

        fig = px.line(
            datapoints,
            x="timestamp",
            y="value",
            markers=True,
            title=metric_name,
            labels={
                "timestamp": "Time",
                "value": unit or "Value",
            },
        )
        fig.update_layout(
            height=320,
            margin={"l": 20, "r": 20, "t": 45, "b": 20},
        )
        st.plotly_chart(fig, width="stretch")


def render_cloudtrail_events_table(
    events: list[dict[str, Any]],
    error_message: str | None,
) -> None:
    st.subheader("Recent CloudTrail Events")

    if error_message:
        st.warning(f"CloudTrail events are unavailable: {error_message}")

    events_table = build_cloudtrail_events_table(events)
    if events_table.empty:
        st.info("No recent infrastructure changes found for this lookback window.")

    st.dataframe(events_table, width="stretch", hide_index=True)


def main() -> None:
    st.set_page_config(
        page_title="AWS AIOps Insights Dashboard",
        layout="wide",
    )

    config = render_sidebar()

    st.title("AWS AIOps Insights Dashboard")
    st.caption("AWS infrastructure activity, health signals, and RCA context in one view.")

    st.subheader("Analysis Scope")
    st.write(
        {
            "AWS Region": config.aws_region,
            "EC2 Instance ID": config.ec2_instance_id or "Not provided",
            "Lookback Window Hours": config.lookback_window_hours,
        }
    )

    metric_series = build_placeholder_cloudwatch_metrics(config.lookback_window_hours)
    metrics = build_metric_summary(metric_series)
    cloudtrail_events, cloudtrail_error = fetch_recent_cloudtrail_events(
        config.aws_region,
        config.lookback_window_hours,
    )
    health_score = calculate_health_score(metrics.to_dict(orient="records"))
    rule_findings = evaluate_rules(metrics.to_dict(orient="records"))
    evidence = build_evidence_bundle(
        instance_id=config.ec2_instance_id,
        region=config.aws_region,
        lookback_window_hours=config.lookback_window_hours,
        metrics=metrics.to_dict(orient="records"),
        findings=rule_findings,
    )
    recommendations = recommend_remediation(rule_findings)
    prompt_preview = build_rca_prompt(evidence)

    health_kpi, infra_changes_kpi, lookback_kpi = st.columns(3)
    health_kpi.metric("Health Score", health_score)
    infra_changes_kpi.metric("Recent Infra Changes", len(cloudtrail_events))
    lookback_kpi.metric("Lookback Window", f"{config.lookback_window_hours}h")

    left, right = st.columns(2)
    with left:
        st.subheader("Metric Summary")
        st.dataframe(metrics, width="stretch")

    with right:
        st.subheader("Rule Findings")
        st.json(rule_findings)

    render_cloudwatch_metric_charts(metric_series)
    render_cloudtrail_events_table(cloudtrail_events, cloudtrail_error)

    st.subheader("Evidence Bundle")
    st.json(evidence)

    st.subheader("Recommended Remediation")
    st.json(recommendations)

    with st.expander("AI Prompt Preview"):
        st.text(prompt_preview)


if __name__ == "__main__":
    main()
