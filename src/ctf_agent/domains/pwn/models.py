"""Structured observations produced by the deterministic Pwn toolchain."""

from typing import Literal

from pydantic import Field

from ...models.base import StrictModel


class ELFProtections(StrictModel):
    pie: bool
    nx: bool
    canary: bool
    relro: Literal["none", "partial", "full", "unknown"]


class ELFSymbol(StrictModel):
    name: str
    address: int = Field(ge=0)
    imported: bool = False


class ELFSection(StrictModel):
    name: str
    address: int = Field(ge=0)
    size: int = Field(ge=0)
    executable: bool = False
    writable: bool = False


class ELFAnalysis(StrictModel):
    path: str
    file_type: Literal["ELF"]
    architecture: Literal["amd64", "x86-64"]
    bits: Literal[32, 64]
    endian: Literal["little", "big"]
    entrypoint: int = Field(ge=0)
    executable: bool
    statically_linked: bool
    stripped: bool
    protections: ELFProtections
    symbols: tuple[ELFSymbol, ...] = ()
    sections: tuple[ELFSection, ...] = ()


class CyclicResult(StrictModel):
    operation: Literal["generate", "find"]
    length: int | None = Field(default=None, ge=1)
    pattern_hex: str | None = Field(default=None, pattern=r"^(?:[0-9a-f]{2})+$")
    needle: str | None = None
    offset: int | None = Field(default=None, ge=-1)


class FormatProbeResult(StrictModel):
    operation: Literal["probe"]
    controlled: bool
    argument_index: int | None = Field(default=None, ge=1, le=32)
    probes: int = Field(ge=1, le=32)
    marker_hex: str = Field(pattern=r"^[0-9a-f]{16}$")


class FormatWriteResult(StrictModel):
    operation: Literal["write"]
    target_symbol: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
    target_address: int = Field(ge=0)
    target_value: int = Field(ge=0, le=0xFFFFFFFF)
    argument_index: int = Field(ge=1, le=32)
    payload_size: int = Field(ge=1, le=4096)
    success: bool
    success_marker: str = Field(min_length=1, max_length=128)
