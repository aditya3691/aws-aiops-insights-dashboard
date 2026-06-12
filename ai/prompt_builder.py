def build_ai_rca_prompt(evidence: dict) -> str:
    return f"""
You are an AWS AIOps incident analyst.

Analyze the following AWS infrastructure evidence and produce a concise RCA.

Evidence:
{evidence}

Return the response in this structure:

1. Incident Summary
2. Current Health Status
3. Most Likely Root Cause
4. Evidence Supporting RCA
5. Business / Service Impact
6. Immediate Remediation
7. Long-Term Prevention
8. Confidence Score
9. Missing Evidence

Rules:
- Do not guess beyond the evidence.
- If the evidence is weak, say so.
- Prefer practical AWS remediation steps.
- Separate confirmed facts from likely causes.
"""