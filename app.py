import json
import os
from datetime import (
    datetime,
    timedelta,
    timezone,
)

import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv
from streamlit_autorefresh import (
    st_autorefresh,
)

from ai.ai_client import (
    AIConfigurationError,
    AIResponseError,
    generate_ai_rca,
)
from ai.prompt_builder import (
    build_ai_rca_prompt,
)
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
    list_log_streams,
    query_log_feed,
)
from rca.feed_builder import build_ai_feed
from rca.health_score import (
    calculate_health_score,
)
from rca.incident_store import (
    save_incident_report,
)
from rca.rules_engine import (
    generate_rule_based_findings,
)


load_dotenv()


METRIC_HISTORY_DAYS = 30
CLOUDTRAIL_HISTORY_DAYS = 90

# Seven days during testing.
LOG_HISTORY_HOURS = 168

LIVE_LOG_LIMIT = 500

import re
from typing import Any


def extract_source_destination(
    message: str,
) -> dict[str, str]:
    """
    Extract source and destination information from:
    1. JSON application logs
    2. VPC Flow Logs
    3. Common text-based IP formats
    """
    result = {
        "source": "Unknown",
        "destination": "Unknown",
        "source_port": "",
        "destination_port": "",
        "protocol": "",
        "action": "",
    }

    if not message:
        return result

    clean_message = message.strip()

    # -------------------------------------------------
    # 1. JSON log parsing
    # -------------------------------------------------
    try:
        parsed = json.loads(clean_message)

        if isinstance(parsed, dict):
            source_keys = [
                "source",
                "src",
                "srcaddr",
                "source_ip",
                "sourceIp",
                "client_ip",
                "clientIp",
                "remote_addr",
            ]

            destination_keys = [
                "destination",
                "dst",
                "dstaddr",
                "destination_ip",
                "destinationIp",
                "server_ip",
                "serverIp",
                "host",
            ]

            source_port_keys = [
                "srcport",
                "source_port",
                "sourcePort",
            ]

            destination_port_keys = [
                "dstport",
                "destination_port",
                "destinationPort",
                "port",
            ]

            for key in source_keys:
                if parsed.get(key) is not None:
                    result["source"] = str(
                        parsed[key]
                    )
                    break

            for key in destination_keys:
                if parsed.get(key) is not None:
                    result["destination"] = str(
                        parsed[key]
                    )
                    break

            for key in source_port_keys:
                if parsed.get(key) is not None:
                    result["source_port"] = str(
                        parsed[key]
                    )
                    break

            for key in destination_port_keys:
                if parsed.get(key) is not None:
                    result["destination_port"] = str(
                        parsed[key]
                    )
                    break

            result["protocol"] = str(
                parsed.get(
                    "protocol",
                    parsed.get("proto", ""),
                )
            )

            result["action"] = str(
                parsed.get(
                    "action",
                    parsed.get("status", ""),
                )
            )

            if (
                result["source"] != "Unknown"
                or result["destination"] != "Unknown"
            ):
                return result

    except (
        json.JSONDecodeError,
        TypeError,
    ):
        pass

    # -------------------------------------------------
    # 2. VPC Flow Log parsing
    #
    # Default format:
    # version account-id interface-id srcaddr dstaddr
    # srcport dstport protocol packets bytes start end
    # action log-status
    # -------------------------------------------------
    fields = clean_message.split()

    if len(fields) >= 14:
        first_field = fields[0]

        if first_field.isdigit():
            possible_source = fields[3]
            possible_destination = fields[4]

            ip_pattern = re.compile(
                r"^(?:\d{1,3}\.){3}\d{1,3}$"
                r"|^[0-9a-fA-F:]+$"
            )

            if (
                ip_pattern.match(possible_source)
                and ip_pattern.match(
                    possible_destination
                )
            ):
                result["source"] = (
                    possible_source
                )

                result["destination"] = (
                    possible_destination
                )

                result["source_port"] = (
                    fields[5]
                )

                result["destination_port"] = (
                    fields[6]
                )

                result["protocol"] = (
                    fields[7]
                )

                result["action"] = (
                    fields[12]
                )

                return result

    # -------------------------------------------------
    # 3. Text formats such as:
    # src=10.0.1.10 dst=10.0.2.20
    # source_ip: 10.0.1.10
    # destination_ip: 10.0.2.20
    # -------------------------------------------------
    source_patterns = [
        r"\bsrc(?:addr|_ip|ip)?[=:]\s*([0-9a-fA-F:.]+)",
        r"\bsource(?:_ip|Ip)?[=:]\s*([0-9a-fA-F:.]+)",
        r"\bclient(?:_ip|Ip)?[=:]\s*([0-9a-fA-F:.]+)",
    ]

    destination_patterns = [
        r"\bdst(?:addr|_ip|ip)?[=:]\s*([0-9a-fA-F:.]+)",
        r"\bdestination(?:_ip|Ip)?[=:]\s*([0-9a-fA-F:.]+)",
        r"\bserver(?:_ip|Ip)?[=:]\s*([0-9a-fA-F:.]+)",
    ]

    for pattern in source_patterns:
        match = re.search(
            pattern,
            clean_message,
            flags=re.IGNORECASE,
        )

        if match:
            result["source"] = match.group(1)
            break

    for pattern in destination_patterns:
        match = re.search(
            pattern,
            clean_message,
            flags=re.IGNORECASE,
        )

        if match:
            result["destination"] = (
                match.group(1)
            )
            break

    return result


st.set_page_config(
    page_title=(
        "AWS AIOps Insights Dashboard"
    ),
    page_icon="📊",
    layout="wide",
)


st.title(
    "AWS AIOps Insights Dashboard"
)

st.caption(
    "Live AWS monitoring with EC2, "
    "CloudWatch, CloudTrail, CloudWatch "
    "Logs and on-demand OpenRouter RCA."
)


SESSION_DEFAULTS = {
    "dashboard_data": None,
    "logs": [],
    "logs_error": None,
    "logs_query_status": None,
    "logs_group_summaries": [],
    "log_groups_error": None,
    "selected_log_groups": [],
    "debug_log_streams": [],
    "debug_log_streams_error": None,
    "ai_rca_result": None,
    "ai_rca_report_path": None,
    "ai_rca_model": None,
}


for key, default_value in (
    SESSION_DEFAULTS.items()
):
    if key not in st.session_state:
        st.session_state[key] = (
            default_value
        )


def merge_cloudtrail_events(
    general_events: list[dict],
    lifecycle_events: list[dict],
) -> list[dict]:
    merged_events: dict[str, dict] = {}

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

        merged_events[event_key] = event

    events = list(
        merged_events.values()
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
            start_time=(
                cloudtrail_start_time
            ),
            end_time=end_time,
            instance_id=instance_id,
            max_events=500,
        )
    )

    lifecycle_result = (
        lookup_instance_lifecycle_events(
            region=region,
            start_time=(
                cloudtrail_start_time
            ),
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
        lifecycle_events=(
            lifecycle_events
        ),
    )

    cloudtrail_errors = [
        error
        for error in [
            cloudtrail_result.get(
                "error"
            ),
            lifecycle_result.get(
                "error"
            ),
        ]
        if error
    ]

    cloudtrail_error = (
        " | ".join(
            cloudtrail_errors
        )
        if cloudtrail_errors
        else None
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
            cloudtrail_start_time
            .isoformat()
        ),
        "end_time": (
            end_time.isoformat()
        ),
        "last_refreshed": (
            end_time.isoformat()
        ),
    }


def load_cloudwatch_logs(
    region: str,
    log_group_names: list[str],
) -> dict:
    if not log_group_names:
        return {
            "logs": [],
            "error": (
                "Select at least one "
                "CloudWatch log group."
            ),
            "query_status": (
                "NotStarted"
            ),
            "log_count": 0,
            "group_summaries": [],
        }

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
        log_group_names=(
            log_group_names
        ),
        start_time=start_time,
        end_time=end_time,
        limit=LIVE_LOG_LIMIT,
    )


def save_log_result(
    result: dict,
) -> None:
    st.session_state.logs = (
        result.get("logs")
        or []
    )

    st.session_state.logs_error = (
        result.get("error")
    )

    st.session_state.logs_query_status = (
        result.get("query_status")
    )

    st.session_state.logs_group_summaries = (
        result.get(
            "group_summaries"
        )
        or []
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
        placeholder=(
            "i-0123456789abcdef0"
        ),
    )

    st.divider()
    st.header("Live feed")

    auto_refresh_enabled = st.toggle(
        "Live auto-refresh",
        value=True,
    )

    refresh_interval_seconds = (
        st.selectbox(
            "Refresh interval",
            options=[
                30,
                60,
                120,
                300,
            ],
            index=1,
            format_func=lambda value: (
                f"{value} seconds"
            ),
        )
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

    model_options = [
        "openai/gpt-4.1-mini",
        "openai/gpt-4.1",
        "anthropic/claude-sonnet-4",
        "google/gemini-2.5-flash",
        "google/gemini-2.5-pro",
        "deepseek/deepseek-chat-v3-0324",
        "meta-llama/llama-3.3-70b-instruct",
    ]

    if (
        default_model
        not in model_options
    ):
        model_options.insert(
            0,
            default_model,
        )

    selected_model = st.selectbox(
        "AI model",
        options=model_options,
        index=model_options.index(
            default_model
        ),
    )

    custom_model = st.text_input(
        "Custom model ID",
        placeholder=(
            "provider/model-name"
        ),
    )

    active_model = (
        custom_model.strip()
        if custom_model.strip()
        else selected_model
    )

    st.caption(
        f"Active model: "
        f"{active_model}"
    )


if auto_refresh_enabled:
    st_autorefresh(
        interval=(
            refresh_interval_seconds
            * 1000
        ),
        key=(
            "aws_aiops_live_refresh"
        ),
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

    clean_region = (
        region.strip()
    )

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
            (
                st.session_state
                .dashboard_data
            ) = load_aws_telemetry(
                instance_id=(
                    clean_instance_id
                ),
                region=clean_region,
            )

            st.session_state.ai_rca_result = (
                None
            )

            (
                st.session_state
                .ai_rca_report_path
            ) = None

            st.session_state.ai_rca_model = (
                None
            )

    except Exception as error:
        st.error(
            "Dashboard loading failed: "
            f"{error}"
        )
        st.stop()


data = (
    st.session_state
    .dashboard_data
)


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

            (
                st.session_state
                .dashboard_data
            ) = refreshed_data

            data = refreshed_data

            selected_groups = (
                st.session_state
                .selected_log_groups
                or []
            )

            if selected_groups:
                result = (
                    load_cloudwatch_logs(
                        region=(
                            current_region
                        ),
                        log_group_names=(
                            selected_groups
                        ),
                    )
                )

                save_log_result(
                    result
                )

        except Exception as error:
            st.warning(
                "Live refresh failed: "
                f"{error}"
            )


data = (
    st.session_state
    .dashboard_data
)


if not data:
    st.info(
        "Enter an EC2 instance ID "
        "and click 'Load dashboard'."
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
    data.get(
        "lifecycle_events"
    )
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


log_group_result = (
    list_log_groups(
        region=data.get(
            "region",
            region,
        )
    )
)

available_log_groups = (
    log_group_result.get(
        "log_groups"
    )
    or []
)

st.session_state.log_groups_error = (
    log_group_result.get(
        "error"
    )
)


with st.sidebar:
    st.divider()
    st.header(
        "CloudWatch Logs"
    )

    if (
        st.session_state
        .log_groups_error
    ):
        st.error(
            "Unable to list log groups: "
            f"{st.session_state.log_groups_error}"
        )

    st.caption(
        "Log groups found: "
        f"{len(available_log_groups)}"
    )

    selected_log_groups = (
        st.multiselect(
            "Log groups included in feed",
            options=(
                available_log_groups
            ),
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

    (
        st.session_state
        .selected_log_groups
    ) = selected_log_groups

    load_logs_button = st.button(
        "Load log feed",
        use_container_width=True,
    )

    st.caption(
        "Log history queried: "
        f"{LOG_HISTORY_HOURS} hours"
    )


if load_logs_button:
    with st.spinner(
        "Reading CloudWatch "
        "log events..."
    ):
        result = load_cloudwatch_logs(
            region=data.get(
                "region"
            ),
            log_group_names=(
                selected_log_groups
            ),
        )

        save_log_result(
            result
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


status_col1, status_col2, (
    status_col3
), status_col4 = st.columns(4)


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


st.subheader(
    "Resource overview"
)

resource_col1, resource_col2, (
    resource_col3
) = st.columns(3)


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
                "Instance IDs": (
                    ", ".join(
                        event.get(
                            "referenced_instance_ids",
                            [],
                        )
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

    st.dataframe(
        pd.DataFrame(
            lifecycle_rows
        )
        .fillna("Unknown")
        .astype(str),
        use_container_width=True,
        hide_index=True,
    )

else:
    st.warning(
        "No matching EC2 lifecycle "
        "events were found."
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
            metrics.get(
                metric_name
            )
            or {}
        )

        with tab:
            datapoints = (
                metric_data.get(
                    "datapoints"
                )
                or []
            )

            rows = []

            for point in datapoints:
                timestamp = (
                    point.get(
                        "Timestamp"
                    )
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

            chart_data = (
                pd.DataFrame(rows)
            )

            if not chart_data.empty:
                (
                    chart_data[
                        "Timestamp"
                    ]
                ) = pd.to_datetime(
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
                        title=(
                            metric_name
                        ),
                    )

                    st.plotly_chart(
                        fig,
                        use_container_width=True,
                    )


st.subheader("CloudWatch Logs feed")

logs_error = (
st.session_state.logs_error
)

logs_query_status = (
st.session_state.logs_query_status
)

group_summaries = (
st.session_state.logs_group_summaries
or []
)

summary_col1, summary_col2, summary_col3 = (
st.columns(3)
)

summary_col1.metric(
"Selected log groups",
len(selected_log_groups),
)

summary_col2.metric(
"Log events returned",
len(logs),
)

summary_col3.metric(
"Query status",
logs_query_status
or "Not started",
)

if logs_error:
st.error(
"CloudWatch Logs retrieval issue: "
f"{logs_error}"
)

if group_summaries:
with st.expander(
"Log-group retrieval summary",
expanded=False,
):
st.dataframe(
pd.DataFrame(
group_summaries
)
.fillna("")
.astype(str),
use_container_width=True,
hide_index=True,
)

if not selected_log_groups:
st.info(
"Select one or more CloudWatch "
"log groups from the sidebar."
)

elif logs:
log_rows = []

```
for log in logs:
    message = str(
        log.get(
            "message",
            "",
        )
    )

    network_details = (
        extract_source_destination(
            message
        )
    )

    source = network_details.get(
        "source",
        "Unknown",
    )

    destination = (
        network_details.get(
            "destination",
            "Unknown",
        )
    )

    source_port = (
        network_details.get(
            "source_port",
            "",
        )
    )

    destination_port = (
        network_details.get(
            "destination_port",
            "",
        )
    )

    protocol = (
        network_details.get(
            "protocol",
            "",
        )
    )

    action = network_details.get(
        "action",
        "",
    )

    source_display = source

    if (
        source_port
        and source != "Unknown"
    ):
        source_display = (
            f"{source}:{source_port}"
        )

    destination_display = (
        destination
    )

    if (
        destination_port
        and destination
        != "Unknown"
    ):
        destination_display = (
            f"{destination}:"
            f"{destination_port}"
        )

    log_rows.append(
        {
            "Timestamp": str(
                log.get(
                    "timestamp",
                    "Unknown",
                )
            ),
            "Source": source_display,
            "Destination": (
                destination_display
            ),
            "Protocol": (
                protocol
                or "Unknown"
            ),
            "Action": (
                action
                or "Unknown"
            ),
            "Log group": str(
                log.get(
                    "log_group",
                    "Unknown",
                )
            ),
            "Log stream": str(
                log.get(
                    "log_stream",
                    "Unknown",
                )
            ),
            "Message": message,
        }
    )

logs_df = pd.DataFrame(
    log_rows
)

for column in logs_df.columns:
    logs_df[column] = (
        logs_df[column]
        .fillna("Unknown")
        .astype(str)
    )

st.dataframe(
    logs_df,
    use_container_width=True,
    hide_index=True,
    height=550,
    column_config={
        "Timestamp": (
            st.column_config
            .TextColumn(
                "Timestamp",
                width="medium",
            )
        ),
        "Source": (
            st.column_config
            .TextColumn(
                "Source",
                width="medium",
            )
        ),
        "Destination": (
            st.column_config
            .TextColumn(
                "Destination",
                width="medium",
            )
        ),
        "Protocol": (
            st.column_config
            .TextColumn(
                "Protocol",
                width="small",
            )
        ),
        "Action": (
            st.column_config
            .TextColumn(
                "Action",
                width="small",
            )
        ),
        "Log group": (
            st.column_config
            .TextColumn(
                "Log group",
                width="medium",
            )
        ),
        "Log stream": (
            st.column_config
            .TextColumn(
                "Log stream",
                width="medium",
            )
        ),
        "Message": (
            st.column_config
            .TextColumn(
                "Message",
                width="large",
            )
        ),
    },
)
```

elif selected_log_groups:
st.warning(
"The selected log groups exist, "
"but no log events were returned "
f"for the previous "
f"{LOG_HISTORY_HOURS} hours."
)

with st.expander(
"CloudWatch log-stream diagnostics",
expanded=False,
):
if available_log_groups:
debug_group = st.selectbox(
"Inspect streams in log group",
options=available_log_groups,
key="log_stream_debug_group",
)

    inspect_streams = st.button(
        "Inspect log streams"
    )

    if inspect_streams:
        stream_result = (
            list_log_streams(
                region=data.get(
                    "region"
                ),
                log_group_name=(
                    debug_group
                ),
                limit=100,
            )
        )

        st.session_state.debug_log_streams = (
            stream_result.get(
                "log_streams"
            )
            or []
        )

        (
            st.session_state
            .debug_log_streams_error
        ) = stream_result.get(
            "error"
        )

    if (
        st.session_state
        .debug_log_streams_error
    ):
        st.error(
            st.session_state
            .debug_log_streams_error
        )

    debug_streams = (
        st.session_state
        .debug_log_streams
        or []
    )

    if debug_streams:
        st.dataframe(
            pd.DataFrame(
                debug_streams
            )
            .fillna("Unknown")
            .astype(str),
            use_container_width=True,
            hide_index=True,
        )

    else:
        st.caption(
            "Choose a log group and "
            "click 'Inspect log streams'."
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

        prompt = (
            build_ai_rca_prompt(
                ai_feed
            )
        )

        with st.spinner(
            "Analyzing telemetry..."
        ):
            ai_result = (
                generate_ai_rca(
                    prompt=prompt,
                    model=active_model,
                )
            )

            report_path = (
                save_incident_report(
                    instance_id=(
                        data.get(
                            "instance_id",
                            "unknown-instance",
                        )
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

        (
            st.session_state
            .ai_rca_report_path
        ) = report_path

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
            "AI feed analysis failed: "
            f"{error}"
        )


ai_result = (
    st.session_state
    .ai_rca_result
)


if ai_result:
    st.markdown(
        "### Incident summary"
    )

    st.write(
        ai_result.get(
            "incident_summary",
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
