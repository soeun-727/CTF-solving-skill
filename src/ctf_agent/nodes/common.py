"""Small helpers shared by deterministic parent-graph nodes."""

from typing import Any

from pydantic import ValidationError


def error_record(
    failure_type: str,
    summary: str,
    *,
    retry_from: str,
    recoverable: bool,
) -> dict[str, Any]:
    return {
        "failure_type": failure_type,
        "summary": summary,
        "related_attempt_id": "none",
        "retry_from": retry_from,
        "recoverable": recoverable,
    }


def validation_summary(exc: ValidationError) -> str:
    first = exc.errors(include_url=False)[0]
    location = ".".join(str(part) for part in first["loc"])
    return f"{location}: {first['msg']}" if location else str(first["msg"])

