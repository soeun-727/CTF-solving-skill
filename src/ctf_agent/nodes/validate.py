"""Local/remote evidence gates and retry classification."""

from ..state import CTFState
from .common import error_record


def _has_verified_evidence(state: CTFState) -> bool:
    return any(item.get("verified") for item in state.get("evidence", []))


def validate_local(state: CTFState) -> dict:
    result = state.get("local_result")
    attempts = state.get("local_attempts", 0)
    maximum = state.get("max_local_attempts", 5)
    if result and result.get("success") and _has_verified_evidence(state):
        return {"current_stage": "validate_local", "status": "running"}
    if result and result.get("success"):
        return {
            "current_stage": "validate_local",
            "status": "waiting_for_user",
            "errors": [
                error_record(
                    "hypothesis",
                    "local success was reported without verified evidence",
                    retry_from="validate_local",
                    recoverable=True,
                )
            ],
        }
    if not result:
        return {"current_stage": "validate_local", "status": "waiting_for_user"}
    error = error_record(
        result.get("failure_type", "unknown"),
        result.get("summary", "local validation failed"),
        retry_from=result.get("retry_from", "build_exploit"),
        recoverable=attempts < maximum,
    )
    return {
        "current_stage": "validate_local",
        "status": "failed" if attempts >= maximum else "running",
        "errors": [error],
        "retry_from": error["retry_from"],
    }


def remote_checkpoint(state: CTFState) -> dict:
    remote = state["challenge"]["remote"]
    if not remote["enabled"]:
        return {"current_stage": "remote_checkpoint", "status": "running"}
    gates = (
        state.get("authorization", {}).get("authorized") is True,
        state.get("local_result", {}).get("success") is True,
        _has_verified_evidence(state),
        state.get("remote_attempts", 0) < state.get("max_remote_attempts", 3),
    )
    if all(gates):
        return {"current_stage": "remote_checkpoint", "status": "running"}
    return {
        "current_stage": "remote_checkpoint",
        "status": "blocked",
        "errors": [
            error_record(
                "network",
                "remote execution checkpoint requirements are not satisfied",
                retry_from="remote_checkpoint",
                recoverable=True,
            )
        ],
    }


def validate_remote(state: CTFState) -> dict:
    result = state.get("remote_result")
    attempts = state.get("remote_attempts", 0)
    maximum = state.get("max_remote_attempts", 3)
    if result and result.get("success"):
        return {
            "current_stage": "validate_remote",
            "status": "success",
            "flag_result": result.get("flag_result", {}),
        }
    if not result:
        return {"current_stage": "validate_remote", "status": "waiting_for_user"}
    error = error_record(
        result.get("failure_type", "network"),
        result.get("summary", "remote validation failed"),
        retry_from=result.get("retry_from", "build_exploit"),
        recoverable=attempts < maximum,
    )
    return {
        "current_stage": "validate_remote",
        "status": "failed" if attempts >= maximum else "running",
        "errors": [error],
        "retry_from": error["retry_from"],
    }
