"""Input collection boundary for later filesystem tooling."""

from ..state import CTFState


def ingest(state: CTFState) -> dict:
    challenge = state["challenge"]
    declared = challenge.get("artifacts", [])
    return {
        "current_stage": "ingest",
        "status": "running",
        "environment": {
            **state.get("environment", {}),
            "declared_artifact_count": len(declared),
        },
    }

