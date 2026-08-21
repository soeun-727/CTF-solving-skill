import shutil
import subprocess
from pathlib import Path

import pytest

from ctf_agent.sandbox.policy import SandboxPolicy
from ctf_agent.sandbox.runner import DockerSandboxRunner, ExecutionRequest


def _docker_available() -> bool:
    docker = shutil.which("docker")
    if docker is None:
        return False
    probe = subprocess.run(
        [docker, "info"], capture_output=True, check=False, timeout=10, shell=False
    )
    return probe.returncode == 0


pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not _docker_available(), reason="Docker daemon is unavailable"),
]


def test_safe_command_runs_in_networkless_container(tmp_path: Path):
    runner = DockerSandboxRunner(tmp_path, SandboxPolicy(image="alpine:3.20"))
    result = runner.execute(
        ExecutionRequest(command=("sh", "-c", "printf sandbox-ok"), run_id="integration")
    )

    assert result.status == "success"
    assert result.stdout_path.read_text(encoding="utf-8") == "sandbox-ok"

