"""Create a structured write-up summary; Markdown rendering comes later."""

from ..state import CTFState


def generate_writeup(state: CTFState) -> dict:
    remote_enabled = state["challenge"]["remote"]["enabled"]
    local_success = state.get("local_result", {}).get("success") is True
    remote_success = state.get("remote_result", {}).get("success") is True
    prior_status = state.get("status")
    success = local_success and (not remote_enabled or remote_success)
    final_status = "success" if success else "failed"
    if prior_status == "blocked":
        final_status = "blocked"
    return {
        "current_stage": "generate_writeup",
        "status": final_status,
        "writeup_result": {
            "generated": True,
            "evidence_count": len(state.get("evidence", [])),
            "local_success": local_success,
            "remote_success": remote_success if remote_enabled else None,
        },
    }

