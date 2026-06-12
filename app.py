import streamlit as st
import pandas as pd
import plotly.express as px
from datetime import datetime, timedelta, timezone

from collectors.ec2_collector import get_instance_details
from collectors.cloudwatch_collector import get_ec2_core_metrics
from collectors.cloudtrail_collector import lookup_infra_events

from rca.health_score import calculate_health_score
from rca.rules_engine import generate_rule_based_findings
from rca.evidence_builder import build_evidence_package

from ai.prompt_builder import build_ai_rca_prompt
from ai.ai_client import generate_ai_rca
from dotenv import load_dotenv
import os

load_dotenv()

st.set_page_config(
    page_title="AWS AIOps Insights Dashboard",
    layout="wide"
)

st.title("AWS AIOps Insights Dashboard")
st.caption("Realtime AWS infrastructure visibility with on-demand AI RCA")

with st.sidebar:
    st.header("Resource Selection")
    region = st.text_input("AWS Region",value=os.getenv("AWS_DEFAULT_REGION", "us-east-1"))
    instance_id = st.text_input("EC2 Instance ID")
    lookback_minutes = st.slider("Lookback Window", 15, 360, 60)
    refresh = st.button("Refresh Dashboard")

if not instance_id:
    st.info("Enter an EC2 instance ID to load the dashboard.")
    st.stop()

end_time = datetime.now(timezone.utc)
start_time = end_time - timedelta(minutes=lookback_minutes)

instance = get_instance_details(instance_id, region)
metrics = get_ec2_core_metrics(instance_id, region, start_time, end_time)
events = lookup_infra_events(region, start_time, end_time)

health = calculate_health_score(instance, metrics, events)
findings = generate_rule_based_findings(instance, metrics, events)
evidence = build_evidence_package(instance, metrics, events, health, findings)

# KPI ROW
col1, col2, col3, col4 = st.columns(4)

col1.metric("Health Status", health["status"])
col2.metric("Health Score", health["score"])
col3.metric("Instance State", instance.get("state", "unknown"))
col4.metric("Recent Changes", len(events))

if health["reasons"]:
    st.warning(" | ".join(health["reasons"]))
else:
    st.success("No major infrastructure issues detected from available telemetry.")

# INSTANCE DETAILS
st.subheader("Resource Overview")
st.json(instance)

# METRICS CHARTS
st.subheader("CloudWatch Metrics")

for metric_name, metric_data in metrics.items():
    datapoints = metric_data.get("datapoints", [])

    if datapoints:
        df = pd.DataFrame(datapoints)

        value_col = "Average"
        if value_col in df.columns:
            fig = px.line(
                df,
                x="Timestamp",
                y=value_col,
                title=metric_name
            )
            st.plotly_chart(fig, use_container_width=True)
    else:
        st.info(f"No datapoints found for {metric_name}")

# EVENTS
st.subheader("Recent CloudTrail Events")

if events:
    st.dataframe(pd.DataFrame(events), use_container_width=True)
else:
    st.info("No recent infrastructure change events found.")

# RULE-BASED FINDINGS
st.subheader("Rule-Based RCA Findings")

for finding in findings:
    st.markdown(f"### {finding['category']}")
    st.write(f"**Finding:** {finding['finding']}")
    st.write(f"**Severity:** {finding['severity']}")
    st.write(f"**Confidence:** {finding['confidence']}")
    st.write(f"**Evidence:** {finding['evidence']}")
    st.write(f"**Recommendation:** {finding['recommendation']}")

# AI RCA
st.subheader("AI RCA / Insights")

if st.button("Generate AI RCA"):
    with st.spinner("Generating AI RCA from collected evidence..."):
        prompt = build_ai_rca_prompt(evidence)
        ai_response = generate_ai_rca(prompt)

    st.markdown(ai_response)