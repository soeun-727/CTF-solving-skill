"""Bounded flag-pattern validation."""

import re

from pydantic import Field

from ..models.base import StrictModel
from .errors import ToolInputError


class FlagMatch(StrictModel):
    matched: bool
    value: str | None = None
    pattern: str | None = None
    start: int | None = Field(default=None, ge=0)


def find_flag(text: str, patterns: tuple[str, ...], *, max_text_chars: int = 1_000_000) -> FlagMatch:
    """Return the earliest regex match without accepting unbounded input."""

    if len(text) > max_text_chars:
        raise ToolInputError("flag search input exceeds the configured size limit")
    if not patterns or len(patterns) > 16:
        raise ToolInputError("between 1 and 16 flag patterns are required")

    candidates: list[tuple[int, str, str]] = []
    for pattern in patterns:
        if len(pattern) > 256:
            raise ToolInputError("flag pattern is too long")
        try:
            match = re.search(pattern, text)
        except re.error as exc:
            raise ToolInputError(f"invalid flag pattern: {exc}") from exc
        if match is not None:
            candidates.append((match.start(), match.group(0), pattern))
    if not candidates:
        return FlagMatch(matched=False)
    start, value, pattern = min(candidates, key=lambda item: item[0])
    return FlagMatch(matched=True, value=value, pattern=pattern, start=start)

