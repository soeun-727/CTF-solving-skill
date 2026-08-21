import json
from pathlib import Path

import pytest

from ctf_agent.domains.web import WebRequestStep, WebToolRunner
from ctf_agent.sandbox import ExecutionResult, SandboxPolicy
from ctf_agent.tools import ToolInputError


class FakeRunner:
    def __init__(self, root: Path, payload: dict):
        self.workspace_root = root
        self.policy = SandboxPolicy(image="ctf-agent-web:0.1.0")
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
        return ExecutionResult(execution_id="web1", status="success", command=request.command,
                               exit_code=0, duration_ms=1, stdout_path=stdout,
                               stderr_path=stderr, metadata_path=metadata)


def result_payload():
    return {"operation": "session-probe", "requests_sent": 1, "cookie_names": [],
            "responses": [{"step": 1, "method": "GET", "path": "/", "status": 200,
                           "headers": {"content-type": "text/plain"}, "body": "FLAG{x}"}],
            "success": True, "success_marker": "FLAG{x}"}


def test_web_probe_uses_fixed_local_script(tmp_path: Path):
    fake = FakeRunner(tmp_path, result_payload())
    result, _ = WebToolRunner(fake).session_probe(
        "run-1", "input/app.py", (WebRequestStep(method="GET", path="/"),), "FLAG{x}")
    assert result.success is True
    assert fake.requests[0].command[:3] == (
        "python3", "/opt/ctf-tools/http_session_probe.py", "/workspace/input/app.py")


@pytest.mark.parametrize("path", ["../escape.py", "/tmp/app.py", "C:/app.py"])
def test_web_probe_rejects_app_path_escape(tmp_path: Path, path: str):
    with pytest.raises(ToolInputError):
        WebToolRunner(FakeRunner(tmp_path, result_payload())).session_probe(
            "run-1", path, (WebRequestStep(method="GET", path="/"),), "FLAG{x}")


@pytest.mark.parametrize("path", ["https://example.com/", "//example.com/", "/foo\\bar"])
def test_web_request_model_rejects_external_url(path: str):
    with pytest.raises(ValueError):
        WebRequestStep(method="GET", path=path)


def test_web_probe_request_count_is_bounded(tmp_path: Path):
    with pytest.raises(ToolInputError):
        WebToolRunner(FakeRunner(tmp_path, result_payload())).session_probe(
            "run-1", "input/app.py", (), "FLAG{x}")
