"""Safe placeholders for the Pwn subgraph and exploit builder (stage 6)."""

from ..state import CTFState


def domain_analysis(state: CTFState) -> dict:
    if state.get("vulnerabilities"):
        return {"current_stage": "domain_analysis", "status": "running"}
    return {"current_stage": "domain_analysis", "status": "waiting_for_user"}


def build_exploit(state: CTFState) -> dict:
    if state.get("exploit_plan"):
        return {"current_stage": "build_exploit", "status": "running"}
    return {"current_stage": "build_exploit", "status": "waiting_for_user"}

