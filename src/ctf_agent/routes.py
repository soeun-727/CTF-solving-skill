"""Pure state-routing decisions for the parent graph."""

from typing import Literal

from langgraph.graph import END

from .state import CTFState

TerminalRoute = Literal["__end__"]


def stop_or(next_node: str):
    """Build a router that stops on any non-running workflow status."""

    def route(state: CTFState) -> str:
        return next_node if state.get("status") == "running" else END

    return route


def after_validate_local(
    state: CTFState,
) -> Literal["remote_checkpoint", "diagnose_failure", "generate_writeup"] | TerminalRoute:
    if state.get("status") == "running" and state.get("local_result", {}).get("success"):
        return "remote_checkpoint"
    if state.get("status") == "failed":
        return "generate_writeup"
    if state.get("status") == "waiting_for_user":
        return END
    return "diagnose_failure"


def after_remote_checkpoint(
    state: CTFState,
) -> Literal["validate_remote", "generate_writeup"] | TerminalRoute:
    if state.get("status") in {"blocked", "waiting_for_user"}:
        return END
    remote = state.get("challenge", {}).get("remote", {})
    return "validate_remote" if remote.get("enabled") else "generate_writeup"


def after_validate_remote(
    state: CTFState,
) -> Literal["diagnose_failure", "generate_writeup"] | TerminalRoute:
    if state.get("status") in {"success", "failed"}:
        return "generate_writeup"
    if state.get("status") in {"blocked", "waiting_for_user"}:
        return END
    return "diagnose_failure"


def retry_target(state: CTFState) -> str:
    """Expose the classified retry target for a future domain implementation."""

    return state.get("retry_from", "domain_analysis")
