from dataclasses import dataclass

import pandas as pd
import streamlit as st

from ai.prompt_builder import build_rca_prompt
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


def build_placeholder_metrics() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {"metric": "CPUUtilization", "status": "Pending", "value": None},
            {"metric": "NetworkIn", "status": "Pending", "value": None},
            {"metric": "StatusCheckFailed", "status": "Pending", "value": None},
        ]
    )


def main() -> None:
    st.set_page_config(
        page_title="AWS AIOps Insights Dashboard",
        layout="wide",
    )

    config = render_sidebar()

    st.title("AWS AIOps Insights Dashboard")
    st.caption("Initial Streamlit skeleton. AWS collection is not called from this app yet.")

    st.subheader("Analysis Scope")
    st.write(
        {
            "AWS Region": config.aws_region,
            "EC2 Instance ID": config.ec2_instance_id or "Not provided",
            "Lookback Window Hours": config.lookback_window_hours,
        }
    )

    metrics = build_placeholder_metrics()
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

    left, right = st.columns(2)
    with left:
        st.metric("Health Score", health_score)
        st.dataframe(metrics, use_container_width=True)

    with right:
        st.subheader("Rule Findings")
        st.json(rule_findings)

    st.subheader("Evidence Bundle")
    st.json(evidence)

    st.subheader("Recommended Remediation")
    st.json(recommendations)

    with st.expander("AI Prompt Preview"):
        st.text(prompt_preview)


if __name__ == "__main__":
    main()
