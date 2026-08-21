"""Verified success evidence."""

from typing import Literal

from pydantic import Field

from .base import StrictModel


class Evidence(StrictModel):
    evidence_id: str = Field(min_length=1)
    evidence_type: Literal[
        "flag",
        "shell",
        "target_function",
        "instruction_pointer",
        "file_read",
        "authentication_bypass",
    ]
    source_attempt_id: str = Field(min_length=1)
    value: str = Field(min_length=1)
    verified: bool

