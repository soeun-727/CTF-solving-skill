"""Shared LangGraph state for the parent CTF-solving workflow."""

import operator
from typing import Annotated, Any, Literal

from typing_extensions import TypedDict

RunStatus = Literal[
    "pending",
    "running",
    "waiting_for_user",
    "success",
    "failed",
    "blocked",
]


class CTFState(TypedDict, total=False):
    run_id: str
    challenge: dict[str, Any]
    allowlist: list[dict[str, Any]]
    authorization: dict[str, Any]
    environment: dict[str, Any]
    success_criteria: dict[str, Any]

    artifacts: Annotated[list[dict[str, Any]], operator.add]
    observations: Annotated[list[dict[str, Any]], operator.add]
    hypotheses: Annotated[list[dict[str, Any]], operator.add]
    vulnerabilities: Annotated[list[dict[str, Any]], operator.add]
    exploit_attempts: Annotated[list[dict[str, Any]], operator.add]
    evidence: Annotated[list[dict[str, Any]], operator.add]
    errors: Annotated[list[dict[str, Any]], operator.add]

    exploit_plan: dict[str, Any]
    pwn_analysis: dict[str, Any]
    pwn_findings: dict[str, Any]
    rev_analysis: dict[str, Any]
    rev_findings: dict[str, Any]
    web_findings: dict[str, Any]
    local_result: dict[str, Any]
    remote_result: dict[str, Any]
    flag_result: dict[str, Any]
    writeup_result: dict[str, Any]
    retry_from: str

    current_stage: str
    status: RunStatus
    local_attempts: int
    remote_attempts: int
    max_local_attempts: int
    max_remote_attempts: int


def initial_state(run_id: str, challenge: dict[str, Any]) -> CTFState:
    """Create explicit defaults so reducers and retry routing are deterministic."""

    return CTFState(
        run_id=run_id,
        challenge=challenge,
        allowlist=[],
        artifacts=[],
        observations=[],
        hypotheses=[],
        vulnerabilities=[],
        exploit_attempts=[],
        evidence=[],
        errors=[],
        current_stage="authorize",
        status="pending",
        local_attempts=0,
        remote_attempts=0,
        max_local_attempts=5,
        max_remote_attempts=3,
    )
