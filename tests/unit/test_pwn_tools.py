import json
from pathlib import Path

import pytest

from ctf_agent.domains.pwn.tools import (
    PwnToolConfig,
    PwnToolRunner,
    pwn_sandbox_policy,
    render_local_exploit_template,
    write_local_exploit_template,
)
from ctf_agent.sandbox import ExecutionResult, SandboxPolicy
from ctf_agent.tools import ToolInputError


class FakeSandboxRunner:
    def __init__(self, root: Path, payload: dict):
        self.root = root
        self.workspace_root = root
        self.payload = payload
        self.policy = SandboxPolicy(image="ctf-agent-pwn:0.1.0")
        self.requests = []

    def execute(self, request):
        self.requests.append(request)
        logs = self.root / request.run_id / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        stdout = logs / "stdout"
        stderr = logs / "stderr"
        metadata = logs / "metadata.json"
        stdout.write_text(json.dumps(self.payload), encoding="utf-8")
        stderr.write_text("", encoding="utf-8")
        metadata.write_text("{}", encoding="utf-8")
        return ExecutionResult(
            execution_id="e1",
            status="success",
            command=request.command,
            exit_code=0,
            duration_ms=1,
            stdout_path=stdout,
            stderr_path=stderr,
            metadata_path=metadata,
        )


def analysis_payload() -> dict:
    return {
        "path": "input/prob",
        "file_type": "ELF",
        "architecture": "amd64",
        "bits": 64,
        "endian": "little",
        "entrypoint": 4198400,
        "executable": True,
        "statically_linked": False,
        "stripped": False,
        "protections": {"pie": False, "nx": True, "canary": False, "relro": "partial"},
        "symbols": [{"name": "gets", "address": 4198448, "imported": True}],
        "sections": [{"name": ".text", "address": 4198400, "size": 128, "executable": True}],
    }


def test_inspect_elf_uses_fixed_container_script(tmp_path: Path):
    fake = FakeSandboxRunner(tmp_path, analysis_payload())
    tools = PwnToolRunner(fake, PwnToolConfig())
    analysis, _ = tools.inspect_elf("run-1", "input/prob")
    assert analysis.bits == 64
    assert fake.requests[0].command == (
        "python3",
        "/opt/ctf-tools/inspect_elf.py",
        "/workspace/input/prob",
    )


@pytest.mark.parametrize("path", ["../escape", "/etc/passwd", "dir/../../escape", "C:/host"])
def test_pwn_tool_rejects_paths_outside_workspace(tmp_path: Path, path: str):
    fake = FakeSandboxRunner(tmp_path, analysis_payload())
    with pytest.raises(ToolInputError):
        PwnToolRunner(fake).inspect_elf("run-1", path)


def test_static_tool_name_is_checked_at_runtime(tmp_path: Path):
    fake = FakeSandboxRunner(tmp_path, {})
    with pytest.raises(ToolInputError):
        PwnToolRunner(fake).run_static_tool("run-1", "shell", "input/prob")


def test_cyclic_operations_are_bounded_and_fixed(tmp_path: Path):
    generate = FakeSandboxRunner(
        tmp_path, {"operation": "generate", "length": 4, "pattern_hex": "61616162"}
    )
    result, _ = PwnToolRunner(generate).cyclic_generate("run-1", 4)
    assert result.pattern_hex == "61616162"
    with pytest.raises(ToolInputError):
        PwnToolRunner(generate).cyclic_generate("run-1", 1_000_001)

    find = FakeSandboxRunner(
        tmp_path, {"operation": "find", "needle": "0x61616162", "offset": 4}
    )
    result, _ = PwnToolRunner(find).cyclic_find("run-1", "0x61616162")
    assert result.offset == 4


def test_format_operations_are_bounded_and_fixed(tmp_path: Path):
    probe = FakeSandboxRunner(
        tmp_path,
        {"operation": "probe", "controlled": True, "argument_index": 6, "probes": 6,
         "marker_hex": "5157455254593132"},
    )
    result, _ = PwnToolRunner(probe).format_probe("run-1", "input/prob", max_index=16)
    assert result.argument_index == 6
    assert probe.requests[0].command[-2:] == ("--max-index", "16")
    with pytest.raises(ToolInputError):
        PwnToolRunner(probe).format_probe("run-1", "input/prob", max_index=33)

    write = FakeSandboxRunner(
        tmp_path,
        {"operation": "write", "target_symbol": "authenticated", "target_address": 4210756,
         "target_value": 0x1337, "argument_index": 6, "payload_size": 48,
         "success": True, "success_marker": "LOCAL_SUCCESS"},
    )
    result, _ = PwnToolRunner(write).format_write(
        "run-1", "input/prob", argument_index=6, target_symbol="authenticated",
        target_value=0x1337, success_marker="LOCAL_SUCCESS",
    )
    assert result.success is True
    with pytest.raises(ToolInputError):
        PwnToolRunner(write).format_write(
            "run-1", "input/prob", argument_index=0, target_symbol="authenticated",
            target_value=0x1337, success_marker="LOCAL_SUCCESS",
        )


def test_generated_exploit_template_is_local_only(tmp_path: Path):
    text = render_local_exploit_template("input/prob")
    assert "process(elf.path)" in text
    assert "remote(" not in text
    (tmp_path / "run-1").mkdir()
    target = write_local_exploit_template(
        tmp_path, "run-1", "exploits/exploit.py", "input/prob"
    )
    assert target.read_text(encoding="utf-8") == text


def test_exploit_template_refuses_overwrite(tmp_path: Path):
    output = tmp_path / "run-1" / "exploits" / "exploit.py"
    output.parent.mkdir(parents=True)
    output.write_text("preserve", encoding="utf-8")
    with pytest.raises(ToolInputError):
        write_local_exploit_template(tmp_path, "run-1", "exploits/exploit.py", "input/prob")
    assert output.read_text(encoding="utf-8") == "preserve"


def test_gdb_command_file_rejects_shell_escape(tmp_path: Path):
    run_root = tmp_path / "run-1"
    run_root.mkdir()
    command_file = run_root / "gdb.cmd"
    command_file.write_text("shell touch /workspace/tampered\n", encoding="utf-8")
    fake = FakeSandboxRunner(tmp_path, {})
    with pytest.raises(ToolInputError):
        PwnToolRunner(fake).gdb_batch("run-1", "input/prob", "gdb.cmd")


def test_pwn_runner_requires_expected_toolchain_image(tmp_path: Path):
    fake = FakeSandboxRunner(tmp_path, analysis_payload())
    fake.policy = SandboxPolicy(image="alpine:3.20")
    with pytest.raises(ToolInputError):
        PwnToolRunner(fake)


def test_pwn_policy_sizes_debugger_without_weakening_isolation():
    policy = pwn_sandbox_policy()
    assert policy.memory_mb == 512
    assert policy.tmpfs_mb == 128
    assert policy.network == "none"
    assert policy.cap_drop == ("ALL",)
    assert policy.privileged is False


def test_gdb_allowlist_accepts_read_only_debug_commands(tmp_path: Path):
    run_root = tmp_path / "run-1"
    input_dir = run_root / "input"
    input_dir.mkdir(parents=True)
    (input_dir / "prob").write_bytes(b"fixture")
    command_file = run_root / "gdb.cmd"
    command_file.write_text("set pagination off\nfile /workspace/input/prob\ninfo files\nquit\n")
    payload = {"exit_code": 0, "timed_out": False, "stdout": "ok", "stderr": "", "truncated": False}
    fake = FakeSandboxRunner(tmp_path, payload)
    result, _ = PwnToolRunner(fake).gdb_batch("run-1", "input/prob", "gdb.cmd")
    assert result.exit_code == 0
