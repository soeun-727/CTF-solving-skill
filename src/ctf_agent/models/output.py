"""Stable top-level result returned by the solver."""

from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from .base import StrictModel
from .evidence import Evidence


class SolverOutput(StrictModel):
    status: Literal["success", "failed", "blocked", "waiting_for_user"]
    environment_summary: dict[str, Any] = Field(default_factory=dict)
    vulnerability: dict[str, Any] | None = None
    exploit_strategy: dict[str, Any] | None = None
    local_validation: dict[str, Any] | None = None
    remote_validation: dict[str, Any] | None = None
    evidence: tuple[Evidence, ...] = ()
    flag: str | None = None
    exploit_path: Path | None = None
    writeup_path: Path | None = None
