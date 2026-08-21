"""Assisted-mode failure checkpoint before a classified retry."""

from ..routes import retry_target
from ..state import CTFState


def diagnose_failure(state: CTFState) -> dict:
    return {
        "current_stage": "diagnose_failure",
        "retry_from": retry_target(state),
        "status": "waiting_for_user",
    }

