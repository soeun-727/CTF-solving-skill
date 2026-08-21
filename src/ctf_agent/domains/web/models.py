"""Structured request and response records for local Web challenge validation."""

from typing import Literal

from pydantic import Field, field_validator

from ...models.base import StrictModel


class WebRequestStep(StrictModel):
    method: Literal["GET", "POST"]
    path: str = Field(min_length=1, max_length=2048, pattern=r"^/[ -~]*$")
    body: str = Field(default="", max_length=65536)
    content_type: Literal["application/x-www-form-urlencoded", "application/json"] = (
        "application/x-www-form-urlencoded"
    )

    @field_validator("path")
    @classmethod
    def path_must_remain_local(cls, value: str) -> str:
        if value.startswith("//") or "\\" in value or "://" in value:
            raise ValueError("request path must be a local relative path")
        return value


class WebResponseRecord(StrictModel):
    step: int = Field(ge=1, le=8)
    method: Literal["GET", "POST"]
    path: str
    status: int = Field(ge=100, le=599)
    headers: dict[str, str]
    body: str = Field(max_length=1048576)


class WebProbeResult(StrictModel):
    operation: Literal["session-probe"]
    requests_sent: int = Field(ge=1, le=8)
    cookie_names: tuple[str, ...] = ()
    responses: tuple[WebResponseRecord, ...]
    success: bool
    success_marker: str = Field(min_length=1, max_length=128)
