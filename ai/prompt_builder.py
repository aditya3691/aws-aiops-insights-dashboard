from __future__ import annotations

import json


def build_ai_rca_prompt(
    evidence: dict,
) -> str:
    feed_json = json.dumps(
        evidence,
        indent=2,
        default=str,
    )

    return f"""
You are analyzing a live AWS operations telemetry feed.

Use only the supplied metrics, logs, CloudTrail changes,
resource metadata, health scoring, and rule-based findings.

Do not invent:
- log records
- metric values
- AWS changes
- timestamps
- users
- incidents
- root causes

If the evidence does not establish a root cause, classify the
result as Inconclusive.

Return valid JSON only, without Markdown fences.

Use exactly this structure:

{{
  "incident_summary": "Summary of current condition",
  "health_status": "Healthy, Degraded, Critical, or Inconclusive",
  "affected_resource": {{
    "resource_type": "EC2",
    "resource_id": "Resource ID",
    "region": "AWS region"
  }},
  "most_likely_root_cause": {{
    "category": "Category",
    "description": "Detailed explanation",
    "status": "Confirmed, Probable, or Inconclusive",
    "confidence_score": 0
  }},
  "detected_anomalies": [
    {{
      "signal": "Metric, log, event, or health signal",
      "observation": "What was detected",
      "severity": "Low, Medium, High, or Critical"
    }}
  ],
  "supporting_evidence": [
    {{
      "source": "CloudWatch, CloudWatch Logs, CloudTrail, EC2, or Rule Engine",
      "observation": "Evidence",
      "significance": "Why the evidence matters"
    }}
  ],
  "incident_timeline": [
    {{
      "timestamp": "Timestamp or Unknown",
      "event": "Operational event"
    }}
  ],
  "possible_impact": [
    "Potential impact"
  ],
  "immediate_remediation": [
    {{
      "priority": "P1, P2, or P3",
      "action": "Recommended action",
      "automation_safe": false,
      "approval_required": true
    }}
  ],
  "long_term_prevention": [
    "Preventive action"
  ],
  "missing_evidence": [
    "Missing evidence"
  ],
  "analyst_notes": "Final operational notes"
}}

LIVE AND HISTORICAL TELEMETRY FEED:

{feed_json}
""".strip()