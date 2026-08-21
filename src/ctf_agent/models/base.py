"""Shared validation behavior for external and persisted data models."""

from pydantic import BaseModel, ConfigDict


class StrictModel(BaseModel):
    """Reject unknown fields and prevent accidental mutation after validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

