from __future__ import annotations

import json
import os
from typing import Any

from dotenv import load_dotenv
from openai import (
    APIConnectionError,
    APIStatusError,
    AuthenticationError,
    OpenAI,
    RateLimitError,
)


load_dotenv()


OPENROUTER_BASE_URL = (
    "https://openrouter.ai/api/v1"
)


class AIConfigurationError(Exception):
    """OpenRouter configuration is missing or invalid."""


class AIResponseError(Exception):
    """OpenRouter returned an unusable response."""


def get_openrouter_client() -> OpenAI:
    api_key = os.getenv(
        "OPENROUTER_API_KEY"
    )

    if not api_key:
        raise AIConfigurationError(
            "OPENROUTER_API_KEY is missing from .env."
        )

    return OpenAI(
        api_key=api_key,
        base_url=OPENROUTER_BASE_URL,
        default_headers={
            "HTTP-Referer": os.getenv(
                "OPENROUTER_SITE_URL",
                "http://localhost:8501",
            ),
            "X-OpenRouter-Title": os.getenv(
                "OPENROUTER_APP_NAME",
                "AWS AIOps Insights Dashboard",
            ),
        },
    )


def _extract_json_object(
    response_text: str,
) -> dict[str, Any]:
    if not response_text:
        raise AIResponseError(
            "The model returned an empty response."
        )

    cleaned = response_text.strip()

    if cleaned.startswith("```"):
        cleaned = cleaned.replace(
            "```json",
            "",
            1,
        )
        cleaned = cleaned.replace(
            "```",
            "",
        ).strip()

    try:
        result = json.loads(cleaned)

        if not isinstance(result, dict):
            raise AIResponseError(
                "The model response was not a JSON object."
            )

        return result

    except json.JSONDecodeError:
        start_index = cleaned.find("{")
        end_index = cleaned.rfind("}")

        if (
            start_index == -1
            or end_index == -1
            or end_index <= start_index
        ):
            raise AIResponseError(
                "The model did not return valid JSON."
            )

        json_text = cleaned[
            start_index:end_index + 1
        ]

        try:
            result = json.loads(json_text)
        except json.JSONDecodeError as error:
            raise AIResponseError(
                "The model response could not be parsed."
            ) from error

        if not isinstance(result, dict):
            raise AIResponseError(
                "The parsed model response was not an object."
            )

        return result


def generate_ai_rca(
    prompt: str,
    model: str,
) -> dict[str, Any]:
    if not model or not model.strip():
        raise AIConfigurationError(
            "Select or enter an OpenRouter model."
        )

    client = get_openrouter_client()

    try:
        response = client.chat.completions.create(
            model=model.strip(),
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a senior AWS AIOps and "
                        "incident RCA analyst. Use only the "
                        "provided telemetry. Return valid JSON only."
                    ),
                },
                {
                    "role": "user",
                    "content": prompt,
                },
            ],
            temperature=0.1,
        )

        if not response.choices:
            raise AIResponseError(
                "OpenRouter returned no completion choices."
            )

        response_text = (
            response.choices[0].message.content
            or ""
        )

        return _extract_json_object(
            response_text
        )

    except AuthenticationError as error:
        raise AIConfigurationError(
            "OpenRouter authentication failed. "
            "Check OPENROUTER_API_KEY."
        ) from error

    except RateLimitError as error:
        raise AIResponseError(
            "OpenRouter rate limit or account quota reached."
        ) from error

    except APIConnectionError as error:
        raise AIResponseError(
            "Could not connect to OpenRouter."
        ) from error

    except APIStatusError as error:
        raise AIResponseError(
            f"OpenRouter returned API status "
            f"{error.status_code}."
        ) from error

    except AIResponseError:
        raise

    except Exception as error:
        raise AIResponseError(
            f"OpenRouter analysis failed: {error}"
        ) from error