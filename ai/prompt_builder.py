from typing import Any


def build_rca_prompt(evidence: dict[str, Any]) -> str:
    instance_id = evidence.get("instance_id") or "unknown instance"
    region = evidence.get("region") or "unknown region"
    return (
        "Analyze the following AWS operational evidence and produce a concise "
        f"root-cause assessment for {instance_id} in {region}:\n\n"
        f"{evidence}"
    )
