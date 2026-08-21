import json
from pathlib import Path

import pytest

from ctf_agent.domains.rev import RevToolRunner
from ctf_agent.sandbox import ExecutionResult, SandboxPolicy
from ctf_agent.tools import ToolInputError


class FakeRunner:
    def __init__(self, root: Path, payload: dict):
        self.workspace_root = root
        self.policy = SandboxPolicy(image="ctf-agent-rev:0.1.0")
        self.payload = payload
        self.requests = []

    def execute(self, request):
        self.requests.append(request)
        logs = self.workspace_root / request.run_id / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        stdout, stderr, metadata = logs / "out", logs / "err", logs / "meta"
        stdout.write_text(json.dumps(self.payload), encoding="utf-8")
        stderr.write_text("", encoding="utf-8")
        metadata.write_text("{}", encoding="utf-8")
        return ExecutionResult(execution_id="rev1", status="success", command=request.command,
                               exit_code=0, duration_ms=1, stdout_path=stdout,
                               stderr_path=stderr, metadata_path=metadata)


def analysis_payload():
    return {"path": "input/rev", "file_type": "ELF", "architecture": "amd64", "bits": 64,
            "endian": "little", "entrypoint": 4198400, "pie": False, "stripped": False,
            "imports": ["strcmp"], "symbols": ["main"],
            "strings": [{"value": "ORBIT-7391", "address": 4202500, "section": ".rodata"}]}


def test_rev_inspector_uses_fixed_script(tmp_path: Path):
    fake = FakeRunner(tmp_path, analysis_payload())
    analysis, _ = RevToolRunner(fake).inspect_binary("run-1", "input/rev")
    assert analysis.strings[0].value == "ORBIT-7391"
    assert fake.requests[0].command == (
        "python3", "/opt/ctf-tools/inspect_rev.py", "/workspace/input/rev")


@pytest.mark.parametrize("path", ["../escape", "/etc/passwd", "C:/host"])
def test_rev_tools_reject_workspace_escape(tmp_path: Path, path: str):
    with pytest.raises(ToolInputError):
        RevToolRunner(FakeRunner(tmp_path, analysis_payload())).inspect_binary("run-1", path)


def test_rev_local_validation_is_bounded(tmp_path: Path):
    payload = {"operation": "validate-input", "input_length": 10, "exit_code": 0,
               "success": True, "success_marker": "FLAG{rev_stage8_local}",
               "output": "FLAG{rev_stage8_local}\n"}
    fake = FakeRunner(tmp_path, payload)
    result, _ = RevToolRunner(fake).validate_input(
        "run-1", "input/rev", "ORBIT-7391", "FLAG{rev_stage8_local}")
    assert result.success is True
    with pytest.raises(ToolInputError):
        RevToolRunner(fake).validate_input("run-1", "input/rev", "A" * 257, "FLAG{x}")
