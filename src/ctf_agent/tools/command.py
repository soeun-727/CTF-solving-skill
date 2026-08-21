"""Tool-boundary adapter for the Docker sandbox."""

import uuid
from datetime import UTC, datetime

from ..models import Observation
from ..sandbox import DockerSandboxRunner, ExecutionRequest, ExecutionResult
from .errors import ToolExecutionError, ToolTimeoutError


def execute_command(
    runner: DockerSandboxRunner, request: ExecutionRequest, *, stage: str
) -> tuple[ExecutionResult, Observation]:
    """Execute only through the sandbox and convert its result into an observation."""

    result = runner.execute(request)
    observation = Observation(
        observation_id=uuid.uuid4().hex,
        stage=stage,
        tool_name="docker_sandbox",
        command=result.command,
        summary=f"sandbox command finished with status={result.status}",
        raw_output_path=result.metadata_path,
        exit_code=result.exit_code,
        timestamp=datetime.now(UTC),
    )
    if result.status == "timeout":
        raise ToolTimeoutError(result.error or "sandbox command timed out")
    if result.status == "runner_error":
        raise ToolExecutionError(result.error or "sandbox runner failed")
    return result, observation

