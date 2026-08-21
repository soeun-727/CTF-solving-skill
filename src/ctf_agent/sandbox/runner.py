"""Safe Docker command construction, execution, cleanup, and evidence logging."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .policy import PolicyViolation, SandboxPolicy

_CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")


class ExecutionRequest(BaseModel):
    """A command to execute inside the fixed local sandbox."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    command: tuple[str, ...] = Field(min_length=1, max_length=128)
    run_id: str = Field(min_length=1, max_length=63)
    timeout_seconds: float | None = Field(default=None, gt=0, le=300)
    writable_paths: tuple[str, ...] = Field(default=(), max_length=8)

    @field_validator("command")
    @classmethod
    def command_arguments_must_be_safe_strings(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not item or "\x00" in item for item in value):
            raise ValueError("command arguments must be non-empty and contain no NUL bytes")
        return value

    @field_validator("run_id")
    @classmethod
    def validate_run_id(cls, value: str) -> str:
        if not _CONTAINER_NAME_RE.fullmatch(value) or value in {".", ".."}:
            raise ValueError("run_id contains unsupported characters")
        return value

    @field_validator("writable_paths")
    @classmethod
    def validate_writable_paths(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for value in values:
            path = PurePosixPath(value.replace("\\", "/"))
            if path.is_absolute() or not path.parts:
                raise ValueError("writable paths must be relative to the run workspace")
            if any(part in {"", ".", ".."} or ":" in part for part in path.parts):
                raise ValueError("writable path contains an unsafe component")
            if path.parts[0] != "scratch":
                raise ValueError("writable paths must remain under the scratch directory")
            normalized.append(path.as_posix())
        if len(set(normalized)) != len(normalized):
            raise ValueError("writable paths must be unique")
        return tuple(normalized)


class ExecutionResult(BaseModel):
    """Structured result and paths to raw execution evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: str
    status: Literal["success", "failure", "timeout", "runner_error"]
    command: tuple[str, ...]
    exit_code: int | None
    duration_ms: int
    stdout_path: Path
    stderr_path: Path
    metadata_path: Path
    timed_out: bool = False
    error: str | None = None


class DockerSandboxRunner:
    """Run argument-array commands in a tightly constrained Docker container."""

    def __init__(
        self,
        workspace_root: Path,
        policy: SandboxPolicy | None = None,
        docker_executable: str = "docker",
    ) -> None:
        self.workspace_root = workspace_root.expanduser().resolve()
        if self.workspace_root == Path(self.workspace_root.anchor):
            raise PolicyViolation("workspace root cannot be a filesystem root")
        self.policy = policy or SandboxPolicy()
        self.docker_executable = docker_executable

    def _run_directory(self, run_id: str) -> Path:
        candidate = (self.workspace_root / run_id).resolve()
        if candidate.parent != self.workspace_root:
            raise PolicyViolation("run directory escaped the workspace root")
        return candidate

    def build_command(
        self, request: ExecutionRequest, container_name: str, run_directory: Path
    ) -> list[str]:
        """Build a Docker argv list with no shell interpretation."""

        if not _CONTAINER_NAME_RE.fullmatch(container_name):
            raise PolicyViolation("invalid generated container name")
        resolved_run_directory = run_directory.resolve()
        if resolved_run_directory != self._run_directory(request.run_id):
            raise PolicyViolation("only the selected run workspace may be mounted")

        policy = self.policy
        mounts = [
            "--mount",
            f"type=bind,src={resolved_run_directory},dst=/workspace,readonly",
        ]
        for relative in request.writable_paths:
            host_path = (resolved_run_directory / relative).resolve()
            try:
                host_path.relative_to(resolved_run_directory)
            except ValueError as exc:
                raise PolicyViolation("writable path escaped the run workspace") from exc
            if not host_path.is_dir() or host_path.is_symlink():
                raise PolicyViolation("writable path must be an existing real directory")
            mounts.extend(
                ["--mount", f"type=bind,src={host_path},dst=/workspace/{relative}"]
            )

        args = [
            self.docker_executable,
            "run",
            "--rm",
            "--name",
            container_name,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            policy.user,
            "--cpus",
            str(policy.cpus),
            "--memory",
            f"{policy.memory_mb}m",
            "--memory-swap",
            f"{policy.memory_mb}m",
            "--pids-limit",
            str(policy.pids_limit),
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={policy.tmpfs_mb}m",
            *mounts,
            "--workdir",
            "/workspace",
            policy.image,
            *request.command,
        ]
        return args

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        execution_id = uuid.uuid4().hex
        container_name = f"ctf-{request.run_id}-{execution_id[:12]}"
        run_directory = self._run_directory(request.run_id)
        for relative in request.writable_paths:
            writable = run_directory / relative
            if not writable.parent.resolve().is_relative_to(run_directory):
                raise PolicyViolation("writable path parent escaped the run workspace")
            writable.mkdir(parents=True, exist_ok=True)
            if writable.is_symlink() or not writable.resolve().is_relative_to(run_directory):
                raise PolicyViolation("writable path escaped the run workspace")
        logs_directory = run_directory / "logs"
        logs_directory.mkdir(parents=True, exist_ok=True)
        stdout_path = logs_directory / f"{execution_id}.stdout"
        stderr_path = logs_directory / f"{execution_id}.stderr"
        metadata_path = logs_directory / f"{execution_id}.json"
        docker_command = self.build_command(request, container_name, run_directory)
        timeout = min(request.timeout_seconds or self.policy.timeout_seconds, 300.0)

        started_at = datetime.now(UTC)
        started = time.monotonic()
        status: Literal["success", "failure", "timeout", "runner_error"] = "runner_error"
        exit_code: int | None = None
        timed_out = False
        error: str | None = None

        try:
            completed = subprocess.run(
                docker_command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
                shell=False,
            )
            stdout = completed.stdout
            stderr = completed.stderr
            exit_code = completed.returncode
            status = "success" if exit_code == 0 else "failure"
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or b""
            stderr = exc.stderr or b""
            timed_out = True
            status = "timeout"
            error = f"execution exceeded {timeout:g} seconds"
            self._force_remove(container_name)
        except OSError as exc:
            stdout = b""
            stderr = b""
            error = f"Docker runner unavailable: {exc}"
        duration_ms = int((time.monotonic() - started) * 1000)

        stdout_path.write_bytes(stdout)
        stderr_path.write_bytes(stderr)
        metadata = {
            "execution_id": execution_id,
            "started_at": started_at.isoformat(),
            "duration_ms": duration_ms,
            "status": status,
            "command": list(request.command),
            "exit_code": exit_code,
            "timed_out": timed_out,
            "error": error,
            "sandbox": {
                "image": self.policy.image,
                "network": "none",
                "read_only_root": True,
                "privileged": False,
                "cpus": self.policy.cpus,
                "memory_mb": self.policy.memory_mb,
                "pids_limit": self.policy.pids_limit,
            },
        }
        metadata_path.write_text(
            json.dumps(metadata, ensure_ascii=False, indent=2) + os.linesep,
            encoding="utf-8",
        )
        return ExecutionResult(
            execution_id=execution_id,
            status=status,
            command=request.command,
            exit_code=exit_code,
            duration_ms=duration_ms,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            metadata_path=metadata_path,
            timed_out=timed_out,
            error=error,
        )

    def _force_remove(self, container_name: str) -> None:
        """Best-effort cleanup after a host-side timeout."""

        try:
            subprocess.run(
                [self.docker_executable, "rm", "-f", container_name],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=10,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
