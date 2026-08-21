"""Structured observations produced by the deterministic Rev toolchain."""

from typing import Literal

from pydantic import Field

from ...models.base import StrictModel


class RevString(StrictModel):
    value: str = Field(min_length=4, max_length=256)
    address: int = Field(ge=0)
    section: str = Field(min_length=1, max_length=128)


class RevAnalysis(StrictModel):
    path: str
    file_type: Literal["ELF"]
    architecture: Literal["amd64", "x86-64"]
    bits: Literal[64]
    endian: Literal["little", "big"]
    entrypoint: int = Field(ge=0)
    pie: bool
    stripped: bool
    imports: tuple[str, ...] = ()
    symbols: tuple[str, ...] = ()
    strings: tuple[RevString, ...] = ()


class RevLocalValidation(StrictModel):
    operation: Literal["validate-input"]
    input_length: int = Field(ge=0, le=256)
    exit_code: int | None
    success: bool
    success_marker: str = Field(min_length=1, max_length=128)
    output: str = Field(max_length=65536)
