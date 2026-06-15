import os
from datetime import datetime, timedelta, timezone

import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv

from collectors.cloudtrail_collector import (
    lookup_infra_events,
)
from collectors.cloudwatch_collector import (
    get_ec2_core_metrics,
)
from collectors.ec2_collector import (
    get_instance_details,
)
from rca.health_score import calculate_health_score
from rca.rules_engine import (
    generate_rule_based_findings,
)


load_dotenv()


st.set_page_config(
    page_title="AWS AIOps Insights Dashboard",
    page_icon="📊",
    layout="wide",
)


st.title("AWS AIOps Insights Dashboard")

st.caption(
    "AWS infrastructure monitoring with "
    "health scoring and rule-based RCA"
)


if "dashboard_data" not in st.session_state:
    st.session_state.dashboard_data = None


with st.sidebar:
    st.header("Resource selection")

    default_region = os.getenv(
        "AWS_DEFAULT_REGION",
        "us-east-1",
    )

    region = st.text_input(
        "AWS Region",
        value=default_region,
    )

    instance_id = st.text_input(
        "EC2 Instance ID",
        placeholder="i-0123456789abcdef0",
    )

    lookback_minutes = st.slider(
        "Lookback window in minutes",
        min_value=15,
        max_value=360,
        value=60,
        step=15,
    )

    load_dashboard = st.button(
        "Load dashboard",
        type="primary",
        use_container_width=True,
    )

    clear_dashboard = st.button(
        "Clear dashboard",
        use_container_width=True,
    )


if clear_dashboard:
    st.session_state.dashboard_data = None
    st.rerun()


if load_dashboard:
    clean_instance_id = instance_id.strip()
    clean_region = region.strip()

    if not clean_instance_id:
        st.error("Enter an EC2 instance ID.")
        st.stop()

    if not clean_region:
        st.error("Enter an AWS region.")
        st.stop()

    end_time = datetime.now(timezone.utc)

    start_time = end_time - timedelta(
        minutes=lookback_minutes
    )

    try:
        with st.spinner(
            "Collecting AWS telemetry..."
        ):
            instance = get_instance_details(
                instance_id=clean_instance_id,
                region=clean_region,
            )

            if not instance:
                st.error(
                    "No EC2 instance data was returned."
                )
                st.stop()

            if "error" in instance:
                st.error(instance["error"])
                st.stop()

            metrics = get_ec2_core_metrics(
                instance_id=clean_instance_id,
                region=clean_region,
                start_time=start_time,
                end_time=end_time,
            )

            events = lookup_infra_events(
                region=clean_region,
                start_time=start_time,
                end_time=end_time,
                instance_id=clean_instance_id,
            )

            health = calculate_health_score(
                instance=instance,
                metrics=metrics,
                events=events,
            )

            findings = (
                generate_rule_based_findings(
                    instance=instance,
                    metrics=metrics,
                    events=events,
                )
            )

            st.session_state.dashboard_data = {
                "instance": instance,
                "metrics": metrics,
                "events": events,
                "health": health,
                "findings": findings,
                "start_time": (
                    start_time.isoformat()
                ),
                "end_time": (
                    end_time.isoformat()
                ),
                "region": clean_region,
                "instance_id": clean_instance_id,
            }

    except Exception as error:
        st.error(
            f"Dashboard loading failed: {error}"
        )
        st.stop()


data = st.session_state.dashboard_data


if data is None:
    st.info(
        "Enter an EC2 instance ID in the sidebar "
        "and click 'Load dashboard'."
    )
    st.stop()


instance = data.get("instance") or {}
metrics = data.get("metrics") or {}
events = data.get("events") or []
health = data.get("health") or {}
findings = data.get("findings") or []


st.caption(
    f"Region: {data.get('region', 'Unknown')} | "
    f"Instance: {data.get('instance_id', 'Unknown')} | "
    f"Window: {data.get('start_time', '')} "
    f"to {data.get('end_time', '')}"
)


col1, col2, col3, col4 = st.columns(4)


col1.metric(
    "Health status",
    health.get("status", "Unknown"),
)


col2.metric(
    "Health score",
    f"{health.get('score', 0)}/100",
)


col3.metric(
    "Instance state",
    instance.get("state") or "Unknown",
)


col4.metric(
    "Recent changes",
    len(events),
)


health_status = health.get("status")


if health_status == "Healthy":
    st.success(
        "No major infrastructure issues "
        "were detected."
    )

elif health_status == "Degraded":
    st.warning(
        "The resource is degraded. "
        "Review the findings below."
    )

elif health_status == "Critical":
    st.error(
        "The resource is in a critical state."
    )

else:
    st.info(
        "Health status could not be determined."
    )


health_reasons = health.get("reasons") or []


if health_reasons:
    with st.expander(
        "Health score reasons",
        expanded=False,
    ):
        for reason in health_reasons:
            st.write(f"- {reason}")


st.subheader("Resource overview")


resource_col1, resource_col2, resource_col3 = (
    st.columns(3)
)


with resource_col1:
    st.write(
        f"**Name:** "
        f"{instance.get('name') or 'Unnamed'}"
    )

    st.write(
        f"**Instance ID:** "
        f"{instance.get('instance_id') or 'Unknown'}"
    )

    st.write(
        f"**Instance type:** "
        f"{instance.get('instance_type') or 'Unknown'}"
    )

    st.write(
        f"**State:** "
        f"{instance.get('state') or 'Unknown'}"
    )


with resource_col2:
    st.write(
        f"**VPC:** "
        f"{instance.get('vpc_id') or 'Unknown'}"
    )

    st.write(
        f"**Subnet:** "
        f"{instance.get('subnet_id') or 'Unknown'}"
    )

    st.write(
        f"**Availability Zone:** "
        f"{instance.get('availability_zone') or 'Unknown'}"
    )

    st.write(
        f"**Architecture:** "
        f"{instance.get('architecture') or 'Unknown'}"
    )


with resource_col3:
    st.write(
        f"**Private IP:** "
        f"{instance.get('private_ip') or 'N/A'}"
    )

    st.write(
        f"**Public IP:** "
        f"{instance.get('public_ip') or 'N/A'}"
    )

    security_groups = (
        instance.get("security_groups") or []
    )

    if isinstance(security_groups, list):
        security_group_text = ", ".join(
            str(group)
            for group in security_groups
        )
    else:
        security_group_text = str(
            security_groups
        )

    st.write(
        f"**Security groups:** "
        f"{security_group_text or 'None'}"
    )

    st.write(
        f"**Platform:** "
        f"{instance.get('platform') or 'Unknown'}"
    )


st.subheader("CloudWatch metrics")


if metrics:
    metric_names = list(metrics.keys())

    metric_tabs = st.tabs(metric_names)

    for tab, metric_name in zip(
        metric_tabs,
        metric_names,
    ):
        metric_data = (
            metrics.get(metric_name) or {}
        )

        with tab:
            if metric_data.get("error"):
                st.error(
                    metric_data["error"]
                )
                continue

            metric_col1, metric_col2, metric_col3 = (
                st.columns(3)
            )

            average_value = metric_data.get(
                "average"
            )

            maximum_value = metric_data.get(
                "maximum"
            )

            minimum_value = metric_data.get(
                "minimum"
            )

            metric_col1.metric(
                "Average",
                (
                    average_value
                    if average_value is not None
                    else "N/A"
                ),
            )

            metric_col2.metric(
                "Maximum",
                (
                    maximum_value
                    if maximum_value is not None
                    else "N/A"
                ),
            )

            metric_col3.metric(
                "Minimum",
                (
                    minimum_value
                    if minimum_value is not None
                    else "N/A"
                ),
            )

            datapoints = (
                metric_data.get("datapoints")
                or []
            )

            if datapoints:
                chart_rows = []

                for point in datapoints:
                    timestamp = point.get(
                        "Timestamp"
                    )

                    if timestamp is not None:
                        try:
                            timestamp = (
                                timestamp.isoformat()
                            )
                        except AttributeError:
                            timestamp = str(
                                timestamp
                            )
                    else:
                        timestamp = "Unknown"

                    chart_rows.append(
                        {
                            "Timestamp": timestamp,
                            "Average": point.get(
                                "Average"
                            ),
                            "Maximum": point.get(
                                "Maximum"
                            ),
                            "Minimum": point.get(
                                "Minimum"
                            ),
                        }
                    )

                chart_data = pd.DataFrame(
                    chart_rows
                )

                if (
                    not chart_data.empty
                    and "Average"
                    in chart_data.columns
                ):
                    chart_data[
                        "Timestamp"
                    ] = pd.to_datetime(
                        chart_data["Timestamp"],
                        errors="coerce",
                        utc=True,
                    )

                    chart_data = (
                        chart_data.dropna(
                            subset=["Timestamp"]
                        )
                    )

                    if not chart_data.empty:
                        fig = px.line(
                            chart_data,
                            x="Timestamp",
                            y="Average",
                            title=metric_name,
                            markers=True,
                        )

                        fig.update_layout(
                            xaxis_title="Time",
                            yaxis_title=metric_name,
                        )

                        st.plotly_chart(
                            fig,
                            use_container_width=True,
                        )

                    else:
                        st.info(
                            "No valid timestamped "
                            "datapoints were found."
                        )

            else:
                st.info(
                    f"No datapoints found for "
                    f"{metric_name}."
                )

else:
    st.info(
        "No CloudWatch metrics were returned."
    )


st.subheader("Recent CloudTrail changes")


if events:
    event_rows = []

    for event in events:
        event_time = event.get("event_time")

        if event_time is not None:
            try:
                if hasattr(
                    event_time,
                    "isoformat",
                ):
                    event_time = (
                        event_time.isoformat()
                    )
                else:
                    event_time = str(
                        event_time
                    )
            except Exception:
                event_time = str(
                    event_time
                )
        else:
            event_time = "Unknown"

        event_name = (
            event.get("event_name")
            or "Unknown"
        )

        username = (
            event.get("username")
            or "Unknown"
        )

        resources = (
            event.get("resources")
            or []
        )

        if isinstance(resources, list):
            resource_names = []

            for resource in resources:
                if isinstance(resource, dict):
                    resource_type = (
                        resource.get(
                            "resource_type"
                        )
                        or resource.get(
                            "ResourceType"
                        )
                        or "Unknown"
                    )

                    resource_name = (
                        resource.get(
                            "resource_name"
                        )
                        or resource.get(
                            "ResourceName"
                        )
                        or "Unknown"
                    )

                    resource_names.append(
                        f"{resource_type}: "
                        f"{resource_name}"
                    )

                else:
                    resource_names.append(
                        str(resource)
                    )

            resources_text = "; ".join(
                resource_names
            )

        else:
            resources_text = str(resources)

        event_rows.append(
            {
                "Time": str(event_time),
                "Event": str(event_name),
                "User": str(username),
                "Resources": (
                    resources_text or "None"
                ),
            }
        )

    events_df = pd.DataFrame(
        event_rows,
        columns=[
            "Time",
            "Event",
            "User",
            "Resources",
        ],
    )

    for column in events_df.columns:
        events_df[column] = (
            events_df[column]
            .fillna("Unknown")
            .astype(str)
        )

    st.dataframe(
        events_df,
        use_container_width=True,
        hide_index=True,
    )

else:
    st.info(
        "No relevant CloudTrail events "
        "were found."
    )


st.subheader("Rule-based RCA findings")


if findings:
    for finding in findings:
        severity = (
            finding.get("severity")
            or "Unknown"
        )

        category = (
            finding.get("category")
            or "Uncategorized"
        )

        confidence = finding.get(
            "confidence"
        )

        if isinstance(
            confidence,
            (int, float),
        ):
            confidence_text = (
                f"{int(confidence * 100)}%"
            )
        else:
            confidence_text = "Unknown"

        with st.expander(
            f"{severity} — {category}",
            expanded=True,
        ):
            st.write(
                f"**Finding:** "
                f"{finding.get('finding') or 'Not available'}"
            )

            st.write(
                f"**Confidence:** "
                f"{confidence_text}"
            )

            st.write(
                f"**Evidence:** "
                f"{finding.get('evidence') or 'Not available'}"
            )

            st.write(
                f"**Recommendation:** "
                f"{finding.get('recommendation') or 'Not available'}"
            )

else:
    st.info(
        "No rule-based findings were generated."
    )