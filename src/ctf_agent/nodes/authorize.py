"""Authorization gate; no network connection occurs here."""

from pydantic import ValidationError

from ..models import ChallengeInput
from ..state import CTFState
from ..tools import AllowedEndpoint, ToolError, authorize_remote
from .common import error_record, validation_summary


def authorize(state: CTFState) -> dict:
    try:
        challenge = ChallengeInput.model_validate(state.get("challenge", {}))
        allowlist = tuple(AllowedEndpoint.model_validate(item) for item in state.get("allowlist", []))
        remote_auth = authorize_remote(challenge.remote, allowlist)
    except ValidationError as exc:
        return {
            "current_stage": "authorize",
            "status": "blocked",
            "errors": [
                error_record(
                    "environment",
                    validation_summary(exc),
                    retry_from="authorize",
                    recoverable=True,
                )
            ],
        }
    except ToolError as exc:
        return {
            "current_stage": "authorize",
            "status": "blocked",
            "errors": [
                error_record(
                    "network",
                    str(exc),
                    retry_from="authorize",
                    recoverable=True,
                )
            ],
        }
    return {
        "challenge": challenge.model_dump(mode="json"),
        "authorization": remote_auth.model_dump(mode="json"),
        "current_stage": "authorize",
        "status": "running",
    }

