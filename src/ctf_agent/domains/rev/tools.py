"""Validated wrappers for deterministic Rev commands inside Docker."""

from __future__ import annotations

import json
from pathlib import PurePosixPath

from pydantic import Field

from ...models.base import StrictModel
from ...sandbox import DockerSandboxRunner, ExecutionRequest, ExecutionResult, SandboxPolicy
from ...tools.errors import ToolExecutionError, ToolInputError
from .models import RevAnalysis, RevLocalValidation


class RevToolConfig(StrictModel):
    image: str = "ctf-agent-rev:0.1.0"
    timeout_seconds: float = Field(default=30, gt=0, le=120)


def rev_sandbox_policy(config: RevToolConfig | None = None) -> SandboxPolicy:
    selected = config or RevToolConfig()
    return SandboxPolicy(image=selected.image, timeout_seconds=selected.timeout_seconds)


def _workspace_argument(path: str) -> str:
    candidate = PurePosixPath(path.replace("\\", "/"))
    if candidate.is_absolute() or not candidate.parts:
        raise ToolInputError("Rev tool paths must be relative to the run workspace")
    if any(part in {"", ".", ".."} or ":" in part for part in candidate.parts):
        raise ToolInputError("Rev tool path contains an unsafe component")
    return "/workspace/" + candidate.as_posix()


def _load_json(result: ExecutionResult) -> dict:
    if result.status != "success":
        error = result.stderr_path.read_text(encoding="utf-8", errors="replace")
        raise ToolExecutionError(error.strip() or f"Rev tool failed: {result.status}")
    try:
        return json.loads(result.stdout_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolExecutionError("Rev tool returned invalid JSON") from exc


class RevToolRunner:
    """Expose fixed static inspection and bounded local-input validation only."""

    def __init__(self, runner: DockerSandboxRunner, config: RevToolConfig | None = None) -> None:
        self.runner = runner
        self.config = config or RevToolConfig()
        if runner.policy.image != self.config.image:
            raise ToolInputError("sandbox image does not match the configured Rev toolchain image")

    def inspect_binary(self, run_id: str, binary_path: str) -> tuple[RevAnalysis, ExecutionResult]:
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=("python3", "/opt/ctf-tools/inspect_rev.py", _workspace_argument(binary_path)),
                timeout_seconds=self.config.timeout_seconds,
            )
        )
        return RevAnalysis.model_validate(_load_json(result)), result

    def validate_input(
        self, run_id: str, binary_path: str, candidate: str, success_marker: str
    ) -> tuple[RevLocalValidation, ExecutionResult]:
        if len(candidate.encode("utf-8")) > 256 or any(ord(char) < 32 for char in candidate):
            raise ToolInputError("candidate input must be printable UTF-8 data of at most 256 bytes")
        if not success_marker or len(success_marker) > 128 or any(ord(c) < 32 for c in success_marker):
            raise ToolInputError("invalid success marker")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=("python3", "/opt/ctf-tools/validate_rev.py", _workspace_argument(binary_path),
                         "--input", candidate, "--success-marker", success_marker),
                timeout_seconds=self.config.timeout_seconds,
            )
        )
        return RevLocalValidation.model_validate(_load_json(result)), result
