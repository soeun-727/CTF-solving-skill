"""Declare the mandatory local sandbox boundary without starting a container."""

from ..state import CTFState


def setup_local(state: CTFState) -> dict:
    return {
        "environment": {
            **state.get("environment", {}),
            "sandbox": "docker",
            "network": "none",
            "ready": True,
        },
        "current_stage": "setup_local",
        "status": "running",
    }

