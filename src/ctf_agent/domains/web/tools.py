"""Validated wrapper for a fixed local-only HTTP session probe."""

from __future__ import annotations

import base64
import json
from pathlib import PurePosixPath

from pydantic import Field

from ...models.base import StrictModel
from ...sandbox import DockerSandboxRunner, ExecutionRequest, ExecutionResult, SandboxPolicy
from ...tools.errors import ToolExecutionError, ToolInputError
from .models import WebProbeResult, WebRequestStep


class WebToolConfig(StrictModel):
    image: str = "ctf-agent-web:0.1.0"
    timeout_seconds: float = Field(default=30, gt=0, le=120)


def web_sandbox_policy(config: WebToolConfig | None = None) -> SandboxPolicy:
    selected = config or WebToolConfig()
    return SandboxPolicy(image=selected.image, timeout_seconds=selected.timeout_seconds,
                         memory_mb=256, tmpfs_mb=64)


def _workspace_argument(path: str) -> str:
    candidate = PurePosixPath(path.replace("\\", "/"))
    if candidate.is_absolute() or not candidate.parts:
        raise ToolInputError("Web tool paths must be relative to the run workspace")
    if any(part in {"", ".", ".."} or ":" in part for part in candidate.parts):
        raise ToolInputError("Web tool path contains an unsafe component")
    return "/workspace/" + candidate.as_posix()


class WebToolRunner:
    """Run only a validated request plan against a local app in the same container."""

    def __init__(self, runner: DockerSandboxRunner, config: WebToolConfig | None = None) -> None:
        self.runner = runner
        self.config = config or WebToolConfig()
        if runner.policy.image != self.config.image:
            raise ToolInputError("sandbox image does not match the configured Web toolchain image")

    def session_probe(
        self,
        run_id: str,
        app_path: str,
        steps: tuple[WebRequestStep, ...],
        success_marker: str,
    ) -> tuple[WebProbeResult, ExecutionResult]:
        if not 1 <= len(steps) <= 8:
            raise ToolInputError("a Web session probe requires between 1 and 8 requests")
        if not success_marker or len(success_marker) > 128 or any(ord(c) < 32 for c in success_marker):
            raise ToolInputError("invalid success marker")
        serialized = json.dumps([step.model_dump(mode="json") for step in steps], separators=(",", ":"))
        encoded_plan = base64.urlsafe_b64encode(serialized.encode("utf-8")).decode("ascii")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=("python3", "/opt/ctf-tools/http_session_probe.py",
                         _workspace_argument(app_path), "--steps-b64", encoded_plan,
                         "--success-marker", success_marker),
                timeout_seconds=self.config.timeout_seconds,
            )
        )
        if result.status != "success":
            stderr = result.stderr_path.read_text(encoding="utf-8", errors="replace")
            raise ToolExecutionError(stderr.strip() or f"Web probe failed: {result.status}")
        try:
            payload = json.loads(result.stdout_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ToolExecutionError("Web probe returned invalid JSON") from exc
        return WebProbeResult.model_validate(payload), result
