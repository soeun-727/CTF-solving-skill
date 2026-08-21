"""Directly observed tool output."""

from datetime import datetime
from pathlib import Path

from pydantic import Field

from .base import StrictModel


class Observation(StrictModel):
    observation_id: str = Field(min_length=1)
    stage: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    command: tuple[str, ...]
    summary: str
    raw_output_path: Path
    exit_code: int | None
    timestamp: datetime

