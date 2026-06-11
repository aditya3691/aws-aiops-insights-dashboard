from typing import Any


def generate_ai_summary(prompt: str, model: str = "gpt-4.1-mini") -> dict[str, Any]:
    return {
        "model": model,
        "prompt": prompt,
        "summary": "AI summary generation is not implemented yet.",
    }
