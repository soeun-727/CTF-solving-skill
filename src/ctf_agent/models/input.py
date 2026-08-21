"""Validated challenge input and authorization declarations."""

import re
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator

from .base import StrictModel


class RemoteTarget(StrictModel):
    enabled: bool = False
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)

    @model_validator(mode="after")
    def enabled_target_requires_address(self) -> "RemoteTarget":
        if self.enabled and (not self.host or self.port is None):
            raise ValueError("enabled remote target requires host and port")
        if not self.enabled and (self.host is not None or self.port is not None):
            raise ValueError("disabled remote target must not include host or port")
        return self


class ChallengeConstraints(StrictModel):
    max_attempts: int = Field(default=10, ge=1, le=100)
    timeout_seconds: int = Field(default=1800, ge=1, le=7200)


class ChallengeInput(StrictModel):
    challenge_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    category: Literal["pwn", "rev", "web"]
    statement: str = ""
    artifacts: tuple[Path, ...] = ()
    remote: RemoteTarget = Field(default_factory=RemoteTarget)
    flag_patterns: tuple[str, ...] = (r"DH\{[^\n]+\}", r"flag\{[^\n]+\}")
    mode: Literal["assisted"] = "assisted"
    constraints: ChallengeConstraints = Field(default_factory=ChallengeConstraints)

    @field_validator("flag_patterns")
    @classmethod
    def validate_flag_patterns(cls, patterns: tuple[str, ...]) -> tuple[str, ...]:
        if not patterns or len(patterns) > 16:
            raise ValueError("between 1 and 16 flag patterns are required")
        for pattern in patterns:
            if len(pattern) > 256:
                raise ValueError("flag pattern is too long")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid flag pattern: {exc}") from exc
        return patterns

