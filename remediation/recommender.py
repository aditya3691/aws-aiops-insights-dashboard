from typing import Any


def recommend_remediation(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not findings:
        return []

    return [
        {
            "title": "Wire AWS collectors",
            "priority": "low",
            "description": "Connect collector outputs before generating live remediation.",
        }
    ]
