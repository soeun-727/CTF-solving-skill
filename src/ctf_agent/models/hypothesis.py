"""Model reasoning records, kept separate from direct observations."""

from typing import Literal

from pydantic import Field

from .base import StrictModel


class Hypothesis(StrictModel):
    hypothesis_id: str = Field(min_length=1)
    statement: str = Field(min_length=1)
    evidence_ids: tuple[str, ...] = ()
    confidence: float = Field(ge=0, le=1)
    status: Literal["proposed", "testing", "supported", "rejected", "inconclusive"]
    validation_method: str = Field(min_length=1)


class VulnerabilityCandidate(StrictModel):
    vulnerability_id: str = Field(min_length=1)
    vulnerability_type: str = Field(min_length=1)
    location: str = Field(min_length=1)
    description: str = Field(min_length=1)
    observation_ids: tuple[str, ...] = ()
    hypothesis_ids: tuple[str, ...] = ()
    exploitability: str = Field(min_length=1)
    confidence: float = Field(ge=0, le=1)

