"""Top-level configuration models."""

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .sandbox.policy import SandboxPolicy


class AgentConfig(BaseModel):
    """Configuration shared by one local CTF-agent installation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_root: Path = Path("workspaces")
    sandbox: SandboxPolicy = Field(default_factory=SandboxPolicy)

    @field_validator("workspace_root")
    @classmethod
    def workspace_root_must_not_be_filesystem_root(cls, value: Path) -> Path:
        resolved = value.expanduser().resolve()
        if resolved == Path(resolved.anchor):
            raise ValueError("workspace_root must not be a filesystem root")
        return resolved

