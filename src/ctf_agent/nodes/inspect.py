"""Inspection placeholder; binary analysis is implemented in the Pwn subgraph."""

from ..state import CTFState


def inspect(state: CTFState) -> dict:
    return {
        "current_stage": "inspect",
        "status": "running",
        "environment": {
            **state.get("environment", {}),
            "inspection_boundary": "sandbox_only",
        },
    }

