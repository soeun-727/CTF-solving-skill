import json
import subprocess
from pathlib import Path

import pytest

from ctf_agent.sandbox.policy import PolicyViolation, SandboxPolicy
from ctf_agent.sandbox.runner import DockerSandboxRunner, ExecutionRequest


def test_build_command_applies_security_controls(tmp_path: Path):
    runner = DockerSandboxRunner(tmp_path, SandboxPolicy(image="alpine:3.20"))
    request = ExecutionRequest(command=("printf", "safe"), run_id="sample")
    run_directory = tmp_path / "sample"
    run_directory.mkdir()

    command = runner.build_command(request, "ctf-sample-123", run_directory)

    assert command[-3:] == ["alpine:3.20", "printf", "safe"]
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert "no-new-privileges:true" in command
    assert "--privileged" not in command
    mount = command[command.index("--mount") + 1]
    assert f"src={run_directory.resolve()}" in mount
    assert "dst=/workspace" in mount
    assert "readonly" in mount


def test_build_command_mounts_only_explicit_scratch_directory_read_write(tmp_path: Path):
    runner = DockerSandboxRunner(tmp_path)
    run_directory = tmp_path / "sample"
    scratch = run_directory / "scratch"
    scratch.mkdir(parents=True)
    request = ExecutionRequest(command=("true",), run_id="sample", writable_paths=("scratch",))
    command = runner.build_command(request, "ctf-sample-123", run_directory)
    mounts = [command[index + 1] for index, item in enumerate(command) if item == "--mount"]
    assert mounts[0].endswith("dst=/workspace,readonly")
    assert mounts[1].endswith("dst=/workspace/scratch")
    assert "readonly" not in mounts[1]


def test_build_command_rejects_mount_outside_run_workspace(tmp_path: Path):
    runner = DockerSandboxRunner(tmp_path)
    request = ExecutionRequest(command=("true",), run_id="sample")
    with pytest.raises(PolicyViolation):
        runner.build_command(request, "ctf-sample-123", tmp_path / "other")


def test_execute_writes_structured_logs(tmp_path: Path, monkeypatch):
    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, b"hello\n", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = DockerSandboxRunner(tmp_path)
    result = runner.execute(ExecutionRequest(command=("printf", "hello"), run_id="sample"))

    assert result.status == "success"
    assert result.stdout_path.read_bytes() == b"hello\n"
    metadata = json.loads(result.metadata_path.read_text(encoding="utf-8"))
    assert metadata["command"] == ["printf", "hello"]
    assert metadata["sandbox"]["network"] == "none"
    assert metadata["sandbox"]["privileged"] is False


def test_timeout_forces_container_cleanup(tmp_path: Path, monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[1] == "run":
            raise subprocess.TimeoutExpired(command, 1, output=b"partial", stderr=b"")
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = DockerSandboxRunner(tmp_path)
    result = runner.execute(
        ExecutionRequest(command=("sleep", "10"), run_id="timeout", timeout_seconds=1)
    )

    assert result.status == "timeout"
    assert result.timed_out is True
    assert calls[1][1:3] == ["rm", "-f"]
