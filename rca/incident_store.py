from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


INCIDENT_DIRECTORY = Path(
    "incidents/generated_rca_reports"
)


def _sanitize_filename(
    value: str,
) -> str:
    return re.sub(
        r"[^A-Za-z0-9_.-]",
        "_",
        value,
    )


def save_incident_report(
    instance_id: str,
    region: str,
    evidence: dict,
    ai_rca: dict,
    model: str,
) -> str:
    INCIDENT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%dT%H%M%SZ")

    safe_instance_id = _sanitize_filename(
        instance_id or "unknown-instance"
    )

    filepath = INCIDENT_DIRECTORY / (
        f"rca_{safe_instance_id}_{timestamp}.json"
    )

    report: dict[str, Any] = {
        "report_metadata": {
            "report_id": (
                f"RCA-{safe_instance_id}-{timestamp}"
            ),
            "created_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "instance_id": instance_id,
            "region": region,
            "ai_provider": "OpenRouter",
            "ai_model": model,
        },
        "evidence": evidence,
        "ai_rca": ai_rca,
    }

    with filepath.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            report,
            file,
            indent=2,
            default=str,
        )

    return str(filepath)