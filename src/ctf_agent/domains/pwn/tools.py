"""Validated wrappers for deterministic Pwn commands inside Docker."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import Field

from ...models.base import StrictModel
from ...sandbox import DockerSandboxRunner, ExecutionRequest, ExecutionResult, SandboxPolicy
from ...tools.errors import ToolExecutionError, ToolInputError
from ...tools.filesystem import confined_path
from .models import CyclicResult, ELFAnalysis, FormatProbeResult, FormatWriteResult

StaticToolName = Literal["file", "checksec", "strings", "readelf", "objdump"]
_STATIC_TOOLS = {"file", "checksec", "strings", "readelf", "objdump"}
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_SAFE_GDB_COMMAND = re.compile(
    r"^(?:"
    r"set (?:pagination off|confirm off|disassembly-flavor intel|disable-randomization (?:on|off)|args(?: .*)?)|"
    r"file /workspace/[A-Za-z0-9_./-]+|"
    r"(?:break|b|tbreak|tb)(?: .+)?|"
    r"(?:run|r|continue|c|next|n|step|s|finish)(?: .*)?|"
    r"(?:backtrace|bt)(?: .*)?|"
    r"info (?:registers|files|functions|variables|breakpoints|proc mappings)(?: .*)?|"
    r"x/[A-Za-z0-9]+ .+|"
    r"(?:disassemble|print|p)(?: .+)?|"
    r"(?:quit|q)"
    r")$"
)


class StaticToolResult(StrictModel):
    tool: StaticToolName
    exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    truncated: bool


class GDBBatchResult(StrictModel):
    exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    truncated: bool


class PwnToolConfig(StrictModel):
    image: str = "ctf-agent-pwn:0.1.0"
    inspect_timeout_seconds: float = Field(default=30, gt=0, le=120)
    gdb_timeout_seconds: float = Field(default=45, gt=0, le=120)


def pwn_sandbox_policy(config: PwnToolConfig | None = None) -> SandboxPolicy:
    """Return resource limits sized for Pwndbg without weakening isolation controls."""

    selected = config or PwnToolConfig()
    return SandboxPolicy(
        image=selected.image,
        timeout_seconds=selected.gdb_timeout_seconds,
        memory_mb=512,
        tmpfs_mb=128,
    )


def _workspace_argument(path: str) -> str:
    candidate = PurePosixPath(path.replace("\\", "/"))
    if candidate.is_absolute() or not candidate.parts:
        raise ToolInputError("Pwn tool paths must be relative to the run workspace")
    if any(part in {"", ".", ".."} or ":" in part for part in candidate.parts):
        raise ToolInputError("Pwn tool path contains an unsafe component")
    return "/workspace/" + candidate.as_posix()


def _load_json_result(result: ExecutionResult) -> dict:
    if result.status != "success":
        stderr = result.stderr_path.read_text(encoding="utf-8", errors="replace")
        raise ToolExecutionError(stderr.strip() or f"sandbox tool failed: {result.status}")
    try:
        return json.loads(result.stdout_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolExecutionError("sandbox tool returned invalid JSON") from exc


class PwnToolRunner:
    """Expose only fixed Pwn operations; arbitrary command execution is not accepted."""

    def __init__(self, runner: DockerSandboxRunner, config: PwnToolConfig | None = None) -> None:
        self.runner = runner
        self.config = config or PwnToolConfig()
        if runner.policy.image != self.config.image:
            raise ToolInputError("sandbox image does not match the configured Pwn toolchain image")

    def inspect_elf(self, run_id: str, binary_path: str) -> tuple[ELFAnalysis, ExecutionResult]:
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=("python3", "/opt/ctf-tools/inspect_elf.py", _workspace_argument(binary_path)),
                timeout_seconds=self.config.inspect_timeout_seconds,
            )
        )
        return ELFAnalysis.model_validate(_load_json_result(result)), result

    def run_static_tool(
        self, run_id: str, tool: StaticToolName, binary_path: str
    ) -> tuple[StaticToolResult, ExecutionResult]:
        if tool not in _STATIC_TOOLS:
            raise ToolInputError("static tool is not allowlisted")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=(
                    "python3",
                    "/opt/ctf-tools/static_tool.py",
                    tool,
                    _workspace_argument(binary_path),
                ),
                timeout_seconds=self.config.inspect_timeout_seconds,
            )
        )
        return StaticToolResult.model_validate(_load_json_result(result)), result

    def cyclic_generate(self, run_id: str, length: int) -> tuple[CyclicResult, ExecutionResult]:
        if not 1 <= length <= 1_000_000:
            raise ToolInputError("cyclic length must be between 1 and 1000000")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=("python3", "/opt/ctf-tools/cyclic.py", "generate", str(length)),
            )
        )
        return CyclicResult.model_validate(_load_json_result(result)), result

    def cyclic_find(
        self, run_id: str, needle: str, *, word_size: Literal[4, 8] = 4
    ) -> tuple[CyclicResult, ExecutionResult]:
        if not re.fullmatch(r"(?:0x[0-9a-fA-F]{1,16}|(?:[0-9a-fA-F]{2}){1,16})", needle):
            raise ToolInputError("cyclic needle must be bounded hexadecimal data")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=(
                    "python3",
                    "/opt/ctf-tools/cyclic.py",
                    "find",
                    needle,
                    "--word-size",
                    str(word_size),
                ),
            )
        )
        return CyclicResult.model_validate(_load_json_result(result)), result

    def gdb_batch(
        self, run_id: str, binary_path: str, command_file: str
    ) -> tuple[GDBBatchResult, ExecutionResult]:
        command_path = confined_path(
            Path(run_id) / _workspace_argument(command_file).removeprefix("/workspace/"),
            self.runner.workspace_root,
        )
        content = command_path.read_text(encoding="utf-8")
        if len(content) > 64 * 1024:
            raise ToolInputError("GDB command file exceeds 64 KiB")
        lines = [line.strip() for line in content.splitlines() if line.strip()]
        if not lines or len(lines) > 128 or any(not _SAFE_GDB_COMMAND.fullmatch(line) for line in lines):
            raise ToolInputError("GDB command file contains a non-allowlisted command")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=(
                    "python3",
                    "/opt/ctf-tools/gdb_batch.py",
                    _workspace_argument(binary_path),
                    _workspace_argument(command_file),
                ),
                timeout_seconds=self.config.gdb_timeout_seconds,
            )
        )
        return GDBBatchResult.model_validate(_load_json_result(result)), result

    def format_probe(
        self, run_id: str, binary_path: str, *, max_index: int = 32
    ) -> tuple[FormatProbeResult, ExecutionResult]:
        if not 1 <= max_index <= 32:
            raise ToolInputError("format probe index must be between 1 and 32")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=("python3", "/opt/ctf-tools/format_string.py", "probe", _workspace_argument(binary_path), "--max-index", str(max_index)),
                timeout_seconds=self.config.inspect_timeout_seconds,
            )
        )
        return FormatProbeResult.model_validate(_load_json_result(result)), result

    def format_write(
        self, run_id: str, binary_path: str, *, argument_index: int,
        target_symbol: str, target_value: int, success_marker: str,
    ) -> tuple[FormatWriteResult, ExecutionResult]:
        if not 1 <= argument_index <= 32:
            raise ToolInputError("format argument index must be between 1 and 32")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", target_symbol):
            raise ToolInputError("invalid target symbol")
        if not 0 <= target_value <= 0xFFFFFFFF:
            raise ToolInputError("target value must fit in 32 bits")
        if not success_marker or len(success_marker) > 128 or any(ord(c) < 32 for c in success_marker):
            raise ToolInputError("invalid success marker")
        result = self.runner.execute(
            ExecutionRequest(
                run_id=run_id,
                command=("python3", "/opt/ctf-tools/format_string.py", "write", _workspace_argument(binary_path), "--offset", str(argument_index), "--symbol", target_symbol, "--value", str(target_value), "--success-marker", success_marker),
                timeout_seconds=self.config.inspect_timeout_seconds,
            )
        )
        return FormatWriteResult.model_validate(_load_json_result(result)), result


def render_local_exploit_template(binary_path: str) -> str:
    """Return a local-only pwntools scaffold; it deliberately has no remote mode."""

    safe_path = _workspace_argument(binary_path).removeprefix("/workspace/")
    return f'''#!/usr/bin/env python3
from pwn import ELF, context, process

context.binary = elf = ELF({safe_path!r}, checksec=False)
context.log_level = "info"


def start():
    return process(elf.path)


def build_payload():
    raise NotImplementedError("derive the payload from verified observations")


io = start()
io.sendline(build_payload())
io.interactive()
'''


def write_local_exploit_template(
    workspace_root: Path, run_id: str, output_path: str, binary_path: str
) -> Path:
    if not _RUN_ID_RE.fullmatch(run_id):
        raise ToolInputError("invalid run_id")
    run_root = confined_path(Path(run_id), workspace_root)
    relative = _workspace_argument(output_path).removeprefix("/workspace/")
    target = confined_path(Path(relative), run_root, must_exist=False)
    if target.exists():
        raise ToolInputError("exploit output already exists")
    target.parent.mkdir(parents=True, exist_ok=True)
    target = confined_path(Path(relative), run_root, must_exist=False)
    with target.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(render_local_exploit_template(binary_path))
    return target
