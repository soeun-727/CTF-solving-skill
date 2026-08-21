from pathlib import Path

import pytest

from ctf_agent.sandbox import ExecutionRequest, ExecutionResult
from ctf_agent.tools import ToolExecutionError, ToolTimeoutError, execute_command


class StubRunner:
    def __init__(self, result: ExecutionResult):
        self.result = result

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        return self.result


def make_result(tmp_path: Path, status: str) -> ExecutionResult:
    return ExecutionResult(
        execution_id="e1",
        status=status,
        command=("true",),
        exit_code=0 if status == "success" else None,
        duration_ms=1,
        stdout_path=tmp_path / "stdout",
        stderr_path=tmp_path / "stderr",
        metadata_path=tmp_path / "metadata.json",
        timed_out=status == "timeout",
        error="expected failure" if status in {"timeout", "runner_error"} else None,
    )


def test_execute_command_returns_observation(tmp_path: Path):
    request = ExecutionRequest(command=("true",), run_id="test")
    result, observation = execute_command(
        StubRunner(make_result(tmp_path, "success")), request, stage="inspect"
    )
    assert result.status == "success"
    assert observation.tool_name == "docker_sandbox"
    assert observation.raw_output_path == result.metadata_path


@pytest.mark.parametrize(
    ("status", "error_type"),
    [("timeout", ToolTimeoutError), ("runner_error", ToolExecutionError)],
)
def test_execute_command_classifies_runner_errors(tmp_path: Path, status: str, error_type: type):
    request = ExecutionRequest(command=("true",), run_id="test")
    with pytest.raises(error_type):
        execute_command(StubRunner(make_result(tmp_path, status)), request, stage="inspect")

