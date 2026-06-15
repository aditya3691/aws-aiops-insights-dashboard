import json
import os
from datetime import datetime, timedelta, timezone

import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv
from streamlit_autorefresh import st_autorefresh

from ai.ai_client import (
    AIConfigurationError,
    AIResponseError,
    generate_ai_rca,
)
from ai.prompt_builder import build_ai_rca_prompt
from collectors.cloudtrail_collector import (
    lookup_infra_events,
    lookup_instance_lifecycle_events,
)
from collectors.cloudwatch_collector import (
    get_ec2_core_metrics,
)
from collectors.ec2_collector import (
    get_instance_details,
)
from collectors.logs_collector import (
    list_log_groups,
    query_log_feed,
)
from rca.feed_builder import build_ai_feed
from rca.health_score import calculate_health_score
from rca.incident_store import save_incident_report
from rca.rules_engine import generate_rule_based_findings


load_dotenv()


METRIC_HISTORY_DAYS = 30
CLOUDTRAIL_HISTORY_DAYS = 90
LOG_HISTORY_HOURS = 24
LIVE_LOG_LIMIT = 200


st.set_page_config(
    page_title="AWS AIOps Insights Dashboard",
    page_icon="📊",
    layout="wide",
)


st.title("AWS AIOps Insights Dashboard")

st.caption(
    "Live AWS infrastructure monitoring with "
    "CloudWatch, CloudTrail, CloudWatch Logs and "
    "on-demand OpenRouter RCA."
)


SESSION_DEFAULTS = {
    "dashboard_data": None,
    "logs": [],
    "ai_rca_result": None,
    "ai_rca_report_path": None,
    "ai_rca_model": None,
    "selected_log_groups": [],
}


for key, default_value in SESSION_DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = default_value


def merge_cloudtrail_events(
    general_events: list[dict],
    lifecycle_events: list[dict],
) -> list[dict]:
    merged_events_by_id: dict[str, dict] = {}

    for event in (
        general_events
        + lifecycle_events
    ):
        event_key = (
            event.get("event_id")
            or (
                f"{event.get('event_name')}-"
                f"{event.get('event_time')}"
            )
        )

        merged_events_by_id[
            event_key
        ] = event

    events = list(
        merged_events_by_id.values()
    )

    events.sort(
        key=lambda event: (
            event.get("event_time")
            or ""
        ),
        reverse=True,
    )

    return events


def load_aws_telemetry(
    instance_id: str,
    region: str,
) -> dict:
    end_time = datetime.now(
        timezone.utc
    )

    metric_start_time = (
        end_time
        - timedelta(
            days=METRIC_HISTORY_DAYS
        )
    )

    cloudtrail_start_time = (
        end_time
        - timedelta(
            days=CLOUDTRAIL_HISTORY_DAYS
        )
    )

    instance = get_instance_details(
        instance_id=instance_id,
        region=region,
    )

    if not instance:
        raise RuntimeError(
            "No EC2 instance data was returned."
        )

    if "error" in instance:
        raise RuntimeError(
            instance["error"]
        )

    metrics = get_ec2_core_metrics(
        instance_id=instance_id,
        region=region,
        start_time=metric_start_time,
        end_time=end_time,
    )

    cloudtrail_result = (
        lookup_infra_events(
            region=region,
            start_time=cloudtrail_start_time,
            end_time=end_time,
            instance_id=instance_id,
            max_events=500,
        )
    )

    lifecycle_result = (
        lookup_instance_lifecycle_events(
            region=region,
            start_time=cloudtrail_start_time,
            end_time=end_time,
            instance_id=instance_id,
        )
    )

    general_events = (
        cloudtrail_result.get("events")
        or []
    )

    lifecycle_events = (
        lifecycle_result.get("events")
        or []
    )

    events = merge_cloudtrail_events(
        general_events=general_events,
        lifecycle_events=lifecycle_events,
    )

    cloudtrail_errors = [
        error
        for error in [
            cloudtrail_result.get("error"),
            lifecycle_result.get("error"),
        ]
        if error
    ]

    cloudtrail_error = (
        " | ".join(cloudtrail_errors)
        if cloudtrail_errors
        else None
    )

    health = calculate_health_score(
        instance=instance,
        metrics=metrics,
        events=events,
    )

    findings = generate_rule_based_findings(
        instance=instance,
        metrics=metrics,
        events=events,
    )

    return {
        "instance": instance,
        "metrics": metrics,
        "events": events,
        "lifecycle_events": (
            lifecycle_events
        ),
        "cloudtrail_error": (
            cloudtrail_error
        ),
        "cloudtrail_event_count": (
            len(events)
        ),
        "lifecycle_event_count": (
            len(lifecycle_events)
        ),
        "health": health,
        "findings": findings,
        "region": region,
        "instance_id": instance_id,
        "metric_start_time": (
            metric_start_time.isoformat()
        ),
        "cloudtrail_start_time": (
            cloudtrail_start_time.isoformat()
        ),
        "end_time": end_time.isoformat(),
        "last_refreshed": (
            end_time.isoformat()
        ),
    }


def load_cloudwatch_logs(
    region: str,
    log_group_names: list[str],
) -> list[dict]:
    if not log_group_names:
        return []

    end_time = datetime.now(
        timezone.utc
    )

    start_time = (
        end_time
        - timedelta(
            hours=LOG_HISTORY_HOURS
        )
    )

    return query_log_feed(
        region=region,
        log_group_names=log_group_names,
        start_time=start_time,
        end_time=end_time,
        limit=LIVE_LOG_LIMIT,
    )


def format_metric_value(
    value,
) -> str:
    if value is None:
        return "N/A"

    if isinstance(value, float):
        return f"{value:,.2f}"

    return str(value)


with st.sidebar:
    st.header("AWS resource")

    region = st.text_input(
        "AWS Region",
        value=os.getenv(
            "AWS_DEFAULT_REGION",
            "us-east-1",
        ),
    )

    instance_id = st.text_input(
        "EC2 Instance ID",
        placeholder="i-0123456789abcdef0",
    )

    st.divider()

    st.header("Live feed")

    auto_refresh_enabled = st.toggle(
        "Live auto-refresh",
        value=True,
    )

    refresh_interval_seconds = st.selectbox(
        "Refresh interval",
        options=[30, 60, 120, 300],
        index=1,
        format_func=lambda value: (
            f"{value} seconds"
        ),
    )

    manual_refresh = st.button(
        "Refresh now",
        use_container_width=True,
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

    st.divider()

    st.header("OpenRouter")

    default_model = os.getenv(
        "OPENROUTER_DEFAULT_MODEL",
        "openai/gpt-4.1-mini",
    )

    common_models = [
        "openai/gpt-4.1-mini",
        "openai/gpt-4.1",
        "anthropic/claude-sonnet-4",
        "google/gemini-2.5-flash",
        "google/gemini-2.5-pro",
        "deepseek/deepseek-chat-v3-0324",
        "meta-llama/llama-3.3-70b-instruct",
    ]

    if default_model not in common_models:
        common_models.insert(
            0,
            default_model,
        )

    selected_model = st.selectbox(
        "AI model",
        options=common_models,
        index=common_models.index(
            default_model
        ),
    )

    custom_model = st.text_input(
        "Custom model ID",
        placeholder="provider/model-name",
    )

    active_model = (
        custom_model.strip()
        if custom_model.strip()
        else selected_model
    )

    st.caption(
        f"Active model: {active_model}"
    )


if auto_refresh_enabled:
    st_autorefresh(
        interval=(
            refresh_interval_seconds
            * 1000
        ),
        key="aws_aiops_live_refresh",
    )


if clear_dashboard:
    for key, default_value in (
        SESSION_DEFAULTS.items()
    ):
        st.session_state[key] = (
            default_value
        )

    st.rerun()


if load_dashboard:
    clean_instance_id = (
        instance_id.strip()
    )

    clean_region = region.strip()

    if not clean_instance_id:
        st.error(
            "Enter an EC2 instance ID."
        )
        st.stop()

    if not clean_region:
        st.error(
            "Enter an AWS Region."
        )
        st.stop()

    try:
        with st.spinner(
            "Loading AWS telemetry..."
        ):
            st.session_state.dashboard_data = (
                load_aws_telemetry(
                    instance_id=(
                        clean_instance_id
                    ),
                    region=clean_region,
                )
            )

            st.session_state.ai_rca_result = (
                None
            )

            st.session_state.ai_rca_report_path = (
                None
            )

            st.session_state.ai_rca_model = (
                None
            )

    except Exception as error:
        st.error(
            f"Dashboard loading failed: "
            f"{error}"
        )
        st.stop()


data = st.session_state.dashboard_data


if data and (
    auto_refresh_enabled
    or manual_refresh
):
    current_instance_id = (
        data.get("instance_id")
    )

    current_region = (
        data.get("region")
    )

    if (
        current_instance_id
        and current_region
    ):
        try:
            refreshed_data = (
                load_aws_telemetry(
                    instance_id=(
                        current_instance_id
                    ),
                    region=current_region,
                )
            )

            st.session_state.dashboard_data = (
                refreshed_data
            )

            data = refreshed_data

            selected_groups = (
                st.session_state
                .selected_log_groups
                or []
            )

            if selected_groups:
                st.session_state.logs = (
                    load_cloudwatch_logs(
                        region=(
                            current_region
                        ),
                        log_group_names=(
                            selected_groups
                        ),
                    )
                )

        except Exception as error:
            st.warning(
                f"Live refresh failed: "
                f"{error}"
            )


data = st.session_state.dashboard_data


if not data:
    st.info(
        "Enter an EC2 instance ID and "
        "click 'Load dashboard'."
    )
    st.stop()


instance = (
    data.get("instance")
    or {}
)

metrics = (
    data.get("metrics")
    or {}
)

events = (
    data.get("events")
    or []
)

lifecycle_events = (
    data.get("lifecycle_events")
    or []
)

health = (
    data.get("health")
    or {}
)

findings = (
    data.get("findings")
    or []
)


available_log_groups = (
    list_log_groups(
        region=data.get(
            "region",
            region,
        )
    )
)


with st.sidebar:
    st.divider()

    st.header("CloudWatch Logs")

    selected_log_groups = (
        st.multiselect(
            "Log groups included in feed",
            options=available_log_groups,
            default=[
                item
                for item in (
                    st.session_state
                    .selected_log_groups
                    or []
                )
                if item
                in available_log_groups
            ],
            max_selections=10,
        )
    )

    st.session_state.selected_log_groups = (
        selected_log_groups
    )

    load_logs_button = st.button(
        "Load log feed",
        use_container_width=True,
    )


if load_logs_button:
    with st.spinner(
        "Querying CloudWatch Logs..."
    ):
        st.session_state.logs = (
            load_cloudwatch_logs(
                region=data.get(
                    "region"
                ),
                log_group_names=(
                    selected_log_groups
                ),
            )
        )


logs = (
    st.session_state.logs
    or []
)


st.caption(
    f"Region: "
    f"{data.get('region', 'Unknown')} | "
    f"Instance: "
    f"{data.get('instance_id', 'Unknown')} | "
    f"Last refreshed: "
    f"{data.get('last_refreshed', 'Unknown')}"
)


status_col1, status_col2, status_col3, status_col4 = (
    st.columns(4)
)


status_col1.metric(
    "Health",
    health.get(
        "status",
        "Unknown",
    ),
)


status_col2.metric(
    "Health score",
    f"{health.get('score', 0)}/100",
)


status_col3.metric(
    "Instance state",
    instance.get(
        "state",
        "Unknown",
    ),
)


status_col4.metric(
    "Lifecycle events",
    data.get(
        "lifecycle_event_count",
        len(lifecycle_events),
    ),
)


if health.get("status") == "Healthy":
    st.success(
        "No major infrastructure "
        "issue detected."
    )

elif health.get("status") == "Degraded":
    st.warning(
        "The resource is degraded."
    )

elif health.get("status") == "Critical":
    st.error(
        "The resource is in a "
        "critical state."
    )


st.subheader("Resource overview")


resource_col1, resource_col2, resource_col3 = (
    st.columns(3)
)


with resource_col1:
    st.write(
        f"**Name:** "
        f"{instance.get('name', 'Unnamed')}"
    )

    st.write(
        f"**Instance ID:** "
        f"{instance.get('instance_id', 'Unknown')}"
    )

    st.write(
        f"**Instance type:** "
        f"{instance.get('instance_type', 'Unknown')}"
    )

    st.write(
        f"**Current state:** "
        f"{instance.get('state', 'Unknown')}"
    )


with resource_col2:
    st.write(
        f"**VPC:** "
        f"{instance.get('vpc_id', 'Unknown')}"
    )

    st.write(
        f"**Subnet:** "
        f"{instance.get('subnet_id', 'Unknown')}"
    )

    st.write(
        f"**Availability Zone:** "
        f"{instance.get('availability_zone', 'Unknown')}"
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

    st.write(
        f"**Architecture:** "
        f"{instance.get('architecture', 'Unknown')}"
    )


st.subheader(
    "EC2 lifecycle correlation"
)


if lifecycle_events:
    lifecycle_rows = []

    for event in lifecycle_events:
        lifecycle_rows.append(
            {
                "Time": str(
                    event.get(
                        "event_time",
                        "Unknown",
                    )
                ),
                "Action": str(
                    event.get(
                        "event_name",
                        "Unknown",
                    )
                ),
                "Actor": str(
                    event.get(
                        "username",
                        "Unknown",
                    )
                ),
                "Source IP": str(
                    event.get(
                        "source_ip",
                        "Unknown",
                    )
                ),
                "Instance IDs": ", ".join(
                    event.get(
                        "referenced_instance_ids",
                        [],
                    )
                ),
                "Error": str(
                    event.get(
                        "error_code",
                        "",
                    )
                ),
            }
        )

    lifecycle_df = pd.DataFrame(
        lifecycle_rows
    )

    for column in lifecycle_df.columns:
        lifecycle_df[column] = (
            lifecycle_df[column]
            .fillna("Unknown")
            .astype(str)
        )

    st.dataframe(
        lifecycle_df,
        use_container_width=True,
        hide_index=True,
    )

else:
    st.warning(
        "No matching EC2 lifecycle events "
        "were found in CloudTrail."
    )


cloudtrail_error = data.get(
    "cloudtrail_error"
)


if cloudtrail_error:
    st.error(
        f"CloudTrail query issue: "
        f"{cloudtrail_error}"
    )


st.subheader(
    "Historical CloudWatch metrics"
)


if metrics:
    metric_tabs = st.tabs(
        list(metrics.keys())
    )

    for tab, metric_name in zip(
        metric_tabs,
        metrics.keys(),
    ):
        metric_data = (
            metrics.get(metric_name)
            or {}
        )

        with tab:
            metric_col1, metric_col2, metric_col3 = (
                st.columns(3)
            )

            metric_col1.metric(
                "Average",
                format_metric_value(
                    metric_data.get(
                        "average"
                    )
                ),
            )

            metric_col2.metric(
                "Maximum",
                format_metric_value(
                    metric_data.get(
                        "maximum"
                    )
                ),
            )

            metric_col3.metric(
                "Minimum",
                format_metric_value(
                    metric_data.get(
                        "minimum"
                    )
                ),
            )

            datapoints = (
                metric_data.get(
                    "datapoints"
                )
                or []
            )

            rows = []

            for point in datapoints:
                timestamp = point.get(
                    "Timestamp"
                )

                if hasattr(
                    timestamp,
                    "isoformat",
                ):
                    timestamp = (
                        timestamp.isoformat()
                    )

                rows.append(
                    {
                        "Timestamp": (
                            timestamp
                        ),
                        "Average": (
                            point.get(
                                "Average"
                            )
                        ),
                    }
                )

            chart_data = pd.DataFrame(
                rows
            )

            if not chart_data.empty:
                chart_data[
                    "Timestamp"
                ] = pd.to_datetime(
                    chart_data[
                        "Timestamp"
                    ],
                    errors="coerce",
                    utc=True,
                )

                chart_data = (
                    chart_data.dropna(
                        subset=[
                            "Timestamp"
                        ]
                    )
                )

                if not chart_data.empty:
                    fig = px.line(
                        chart_data,
                        x="Timestamp",
                        y="Average",
                        title=metric_name,
                    )

                    st.plotly_chart(
                        fig,
                        use_container_width=True,
                    )

            else:
                st.info(
                    "No metric datapoints "
                    "were returned."
                )


st.subheader(
    "CloudTrail event feed"
)


st.caption(
    f"Events retrieved: "
    f"{len(events)} | "
    f"Lifecycle events for instance: "
    f"{len(lifecycle_events)}"
)


if events:
    show_instance_only = st.toggle(
        "Show only events related to this EC2 instance",
        value=False,
    )

    show_important_only = st.toggle(
        "Show only operationally important events",
        value=False,
    )

    filtered_events = events

    if show_instance_only:
        filtered_events = [
            event
            for event in filtered_events
            if event.get(
                "is_instance_related",
                False,
            )
        ]

    if show_important_only:
        filtered_events = [
            event
            for event in filtered_events
            if event.get(
                "is_operationally_important",
                False,
            )
        ]

    event_rows = []

    for event in filtered_events:
        resources = (
            event.get("resources")
            or []
        )

        resource_text = "; ".join(
            (
                f"{resource.get('resource_type', 'Unknown')}: "
                f"{resource.get('resource_name', 'Unknown')}"
            )
            for resource in resources
        )

        event_rows.append(
            {
                "Time": str(
                    event.get(
                        "event_time",
                        "Unknown",
                    )
                ),
                "Event": str(
                    event.get(
                        "event_name",
                        "Unknown",
                    )
                ),
                "Service": str(
                    event.get(
                        "event_source",
                        "Unknown",
                    )
                ),
                "Actor": str(
                    event.get(
                        "username",
                        "Unknown",
                    )
                ),
                "Source IP": str(
                    event.get(
                        "source_ip",
                        "Unknown",
                    )
                ),
                "Instance related": str(
                    event.get(
                        "is_instance_related",
                        False,
                    )
                ),
                "Error": str(
                    event.get(
                        "error_code",
                        "",
                    )
                ),
                "Resources": (
                    resource_text
                    or "None listed"
                ),
            }
        )

    if event_rows:
        events_df = pd.DataFrame(
            event_rows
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
            height=500,
        )

    else:
        st.warning(
            "No events match the "
            "selected filters."
        )

else:
    st.warning(
        "No CloudTrail events were "
        "returned."
    )


st.subheader(
    "CloudWatch Logs feed"
)


if not selected_log_groups:
    st.info(
        "Select CloudWatch log groups "
        "from the sidebar."
    )

elif logs:
    log_rows = []

    for log in logs:
        message = str(
            log.get(
                "message",
                "",
            )
        )

        lowered = message.lower()

        if any(
            keyword in lowered
            for keyword in (
                "error",
                "failed",
                "failure",
                "critical",
                "exception",
            )
        ):
            level = "ERROR"

        elif any(
            keyword in lowered
            for keyword in (
                "warn",
                "warning",
                "timeout",
            )
        ):
            level = "WARN"

        else:
            level = "INFO"

        log_rows.append(
            {
                "Time": str(
                    log.get(
                        "timestamp",
                        "Unknown",
                    )
                ),
                "Level": level,
                "Log stream": str(
                    log.get(
                        "log_stream",
                        "Unknown",
                    )
                ),
                "Message": message,
            }
        )

    st.dataframe(
        pd.DataFrame(
            log_rows
        ).astype(str),
        use_container_width=True,
        hide_index=True,
        height=400,
    )

else:
    st.info(
        "No log records were returned."
    )


st.subheader(
    "Rule-based findings"
)


for finding in findings:
    severity = finding.get(
        "severity",
        "Unknown",
    )

    category = finding.get(
        "category",
        "Unknown",
    )

    with st.expander(
        f"{severity} — {category}",
        expanded=True,
    ):
        st.write(
            f"**Finding:** "
            f"{finding.get('finding', 'Unavailable')}"
        )

        st.write(
            f"**Confidence:** "
            f"{int(finding.get('confidence', 0) * 100)}%"
        )

        st.write(
            f"**Evidence:** "
            f"{finding.get('evidence', 'Unavailable')}"
        )

        st.write(
            f"**Recommendation:** "
            f"{finding.get('recommendation', 'Unavailable')}"
        )


st.divider()

st.subheader(
    "AI feed analysis"
)


st.caption(
    "OpenRouter receives the current "
    "EC2 state, lifecycle events, "
    "CloudTrail feed, metric summaries, "
    "rule findings and selected logs."
)


analyze_feed_button = st.button(
    "Analyze Feed",
    type="primary",
)


if analyze_feed_button:
    try:
        ai_feed = build_ai_feed(
            dashboard_data=data,
            logs=logs,
        )

        prompt = build_ai_rca_prompt(
            ai_feed
        )

        with st.spinner(
            f"Analyzing telemetry with "
            f"{active_model}..."
        ):
            ai_result = generate_ai_rca(
                prompt=prompt,
                model=active_model,
            )

            report_path = (
                save_incident_report(
                    instance_id=data.get(
                        "instance_id",
                        "unknown-instance",
                    ),
                    region=data.get(
                        "region",
                        "Unknown",
                    ),
                    evidence=ai_feed,
                    ai_rca=ai_result,
                    model=active_model,
                )
            )

        st.session_state.ai_rca_result = (
            ai_result
        )

        st.session_state.ai_rca_report_path = (
            report_path
        )

        st.session_state.ai_rca_model = (
            active_model
        )

        st.success(
            "AI analysis completed."
        )

    except AIConfigurationError as error:
        st.error(str(error))

    except AIResponseError as error:
        st.error(str(error))

    except Exception as error:
        st.error(
            f"AI feed analysis failed: "
            f"{error}"
        )


ai_result = (
    st.session_state.ai_rca_result
)


if ai_result:
    root_cause = (
        ai_result.get(
            "most_likely_root_cause"
        )
        or {}
    )

    result_col1, result_col2, result_col3 = (
        st.columns(3)
    )

    result_col1.metric(
        "AI health status",
        ai_result.get(
            "health_status",
            "Inconclusive",
        ),
    )

    result_col2.metric(
        "RCA determination",
        root_cause.get(
            "status",
            "Inconclusive",
        ),
    )

    result_col3.metric(
        "Confidence",
        f"{root_cause.get('confidence_score', 0)}%",
    )

    st.caption(
        f"Model: "
        f"{st.session_state.ai_rca_model}"
    )

    st.markdown(
        "### Incident summary"
    )

    st.write(
        ai_result.get(
            "incident_summary",
            "Unavailable",
        )
    )

    st.markdown(
        "### Most likely root cause"
    )

    st.write(
        f"**Category:** "
        f"{root_cause.get('category', 'Unknown')}"
    )

    st.write(
        f"**Description:** "
        f"{root_cause.get('description', 'Unavailable')}"
    )

    st.markdown(
        "### Supporting evidence"
    )

    evidence_rows = []

    for item in (
        ai_result.get(
            "supporting_evidence"
        )
        or []
    ):
        evidence_rows.append(
            {
                "Source": item.get(
                    "source",
                    "Unknown",
                ),
                "Observation": item.get(
                    "observation",
                    "Unavailable",
                ),
                "Significance": item.get(
                    "significance",
                    "Unavailable",
                ),
            }
        )

    if evidence_rows:
        st.dataframe(
            pd.DataFrame(
                evidence_rows
            ).astype(str),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown(
        "### Incident timeline"
    )

    timeline_rows = (
        ai_result.get(
            "incident_timeline"
        )
        or []
    )

    if timeline_rows:
        st.dataframe(
            pd.DataFrame(
                timeline_rows
            ).astype(str),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown(
        "### Immediate remediation"
    )

    remediation_rows = (
        ai_result.get(
            "immediate_remediation"
        )
        or []
    )

    if remediation_rows:
        st.dataframe(
            pd.DataFrame(
                remediation_rows
            ).astype(str),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown(
        "### Long-term prevention"
    )

    for item in (
        ai_result.get(
            "long_term_prevention"
        )
        or []
    ):
        st.write(f"- {item}")

    st.markdown(
        "### Missing evidence"
    )

    for item in (
        ai_result.get(
            "missing_evidence"
        )
        or []
    ):
        st.write(f"- {item}")

    st.markdown(
        "### Analyst notes"
    )

    st.write(
        ai_result.get(
            "analyst_notes",
            "Unavailable",
        )
    )

    report_json = json.dumps(
        ai_result,
        indent=2,
        default=str,
    )

    st.download_button(
        "Download AI analysis",
        data=report_json,
        file_name=(
            f"ai_rca_"
            f"{data.get('instance_id', 'instance')}.json"
        ),
        mime="application/json",
    )

    if (
        st.session_state
        .ai_rca_report_path
    ):
        st.caption(
            "Saved locally: "
            f"{st.session_state.ai_rca_report_path}"
        )