"""Pure validation for explicitly authorized remote CTF endpoints."""

import ipaddress
import re

from pydantic import Field, field_validator

from ..models.base import StrictModel
from ..models.input import RemoteTarget
from .errors import ToolInputError, ToolPolicyError

_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def normalize_host(host: str) -> str:
    value = host.strip().rstrip(".").lower()
    if not value or len(value) > 253 or "://" in value or any(char in value for char in "/\\?#@"):
        raise ToolInputError("remote host must be a bare hostname or IP address")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        labels = value.split(".")
        if not all(_HOST_LABEL.fullmatch(label) for label in labels):
            raise ToolInputError("remote host has invalid syntax")
        return value


class AllowedEndpoint(StrictModel):
    host: str
    port: int = Field(ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        try:
            return normalize_host(value)
        except ToolInputError as exc:
            raise ValueError(str(exc)) from exc


class RemoteAuthorization(StrictModel):
    authorized: bool
    endpoint: AllowedEndpoint | None = None
    reason: str


def authorize_remote(
    target: RemoteTarget, allowlist: tuple[AllowedEndpoint, ...]
) -> RemoteAuthorization:
    """Require an exact normalized host/port match; this function never connects."""

    if not target.enabled:
        return RemoteAuthorization(authorized=False, reason="remote execution is disabled")
    if target.host is None or target.port is None:
        raise ToolInputError("enabled remote target requires host and port")
    requested = AllowedEndpoint(host=target.host, port=target.port)
    if requested not in allowlist:
        raise ToolPolicyError("remote target does not exactly match the allowlist")
    return RemoteAuthorization(authorized=True, endpoint=requested, reason="exact allowlist match")
