"""Validated, non-overridable baseline policy for local challenge execution."""

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator


class PolicyViolation(ValueError):
    """Raised when a requested sandbox operation violates the safety policy."""


_IMAGE_RE = re.compile(
    r"^(?:[a-zA-Z0-9.-]+(?::[0-9]+)?/)?"
    r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9][A-Za-z0-9._-]{0,127})?"
    r"(?:@sha256:[0-9a-f]{64})?$"
)


class SandboxPolicy(BaseModel):
    """Resource limits and immutable security controls for Docker runs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    image: str = "python:3.12-alpine"
    timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    cpus: float = Field(default=0.5, gt=0, le=2)
    memory_mb: int = Field(default=256, ge=32, le=2048)
    pids_limit: int = Field(default=64, ge=8, le=256)
    tmpfs_mb: int = Field(default=64, ge=8, le=256)
    user: str = "65534:65534"
    network: str = "none"
    read_only_root: bool = True
    privileged: bool = False
    cap_drop: tuple[str, ...] = ("ALL",)
    no_new_privileges: bool = True

    @field_validator("image")
    @classmethod
    def validate_image(cls, value: str) -> str:
        if not _IMAGE_RE.fullmatch(value):
            raise ValueError("image must be a valid Docker image reference")
        return value

    @field_validator("network")
    @classmethod
    def network_must_be_disabled(cls, value: str) -> str:
        if value != "none":
            raise ValueError("sandbox network must be 'none'")
        return value

    @field_validator("privileged")
    @classmethod
    def privileged_must_be_disabled(cls, value: bool) -> bool:
        if value:
            raise ValueError("privileged containers are forbidden")
        return value

    @field_validator("read_only_root", "no_new_privileges")
    @classmethod
    def mandatory_controls_must_be_enabled(cls, value: bool) -> bool:
        if not value:
            raise ValueError("mandatory sandbox controls cannot be disabled")
        return value

    @field_validator("cap_drop")
    @classmethod
    def all_capabilities_must_be_dropped(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if value != ("ALL",):
            raise ValueError("all Linux capabilities must be dropped")
        return value

