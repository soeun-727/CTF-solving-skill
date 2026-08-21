"""Exploit execution and classified failure records."""

from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import Field

from .base import StrictModel


class ExploitAttempt(StrictModel):
    attempt_id: str = Field(min_length=1)
    target: Literal["local", "remote"]
    exploit_path: Path
    arguments: tuple[str, ...] = ()
    started_at: datetime
    duration_ms: int = Field(ge=0)
    exit_code: int | None
    stdout_path: Path
    stderr_path: Path
    result: Literal["success", "failure", "timeout"]


class FailureRecord(StrictModel):
    failure_type: Literal[
        "environment",
        "address",
        "libc",
        "timing",
        "interaction",
        "encoding",
        "hypothesis",
        "implementation",
        "network",
        "unknown",
    ]
    summary: str = Field(min_length=1)
    related_attempt_id: str = Field(min_length=1)
    retry_from: str = Field(min_length=1)
    recoverable: bool

