"""References to challenge and generated files."""

from pathlib import Path

from pydantic import Field

from .base import StrictModel


class ArtifactRef(StrictModel):
    artifact_id: str = Field(min_length=1)
    artifact_type: str = Field(min_length=1)
    path: Path
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source: str = Field(min_length=1)
    created_by: str = Field(min_length=1)
    size_bytes: int = Field(ge=0)

