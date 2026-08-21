from pathlib import Path

from ctf_agent.domains.pwn import (
    PwnToolRunner,
    build_pwn_subgraph,
    make_parent_pwn_node,
    make_tool_backed_parent_pwn_node,
)
from ctf_agent.graph import build_parent_graph
from ctf_agent.sandbox import ExecutionResult, SandboxPolicy
from ctf_agent.state import initial_state


def analysis(*, dangerous: bool = True, win: bool = True) -> dict:
    symbols = []
    if dangerous:
        symbols.append({"name": "gets", "address": 4198448, "imported": True})
    if win:
        symbols.append({"name": "win", "address": 4198700, "imported": False})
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
        "symbols": symbols,
        "sections": [],
    }


def challenge() -> dict:
    return {
        "challenge_id": "pwn-subgraph",
        "category": "pwn",
        "remote": {"enabled": False, "host": None, "port": None},
    }


def evidence() -> dict:
    return {
        "evidence_id": "e1",
        "evidence_type": "target_function",
        "source_attempt_id": "a1",
        "value": "win reached",
        "verified": True,
    }


def findings() -> dict:
    return {
        "stack_input_reachable": True,
        "instruction_pointer_control": True,
        "offset": 72,
        "call_site": "vuln+32",
        "observation_ids": ["gdb-1"],
    }


def test_pwn_subgraph_stops_at_hypothesis_without_dynamic_confirmation():
    result = build_pwn_subgraph().invoke(
        {"analysis": analysis(), "hypotheses": [], "vulnerabilities": [], "status": "running"}
    )
    assert result["status"] == "waiting_for_user"
    assert result["hypotheses"][0]["status"] == "proposed"
    assert result["vulnerabilities"] == []


def test_pwn_subgraph_plans_ret2win_from_verified_control():
    result = build_pwn_subgraph().invoke(
        {
            "analysis": analysis(),
            "findings": findings(),
            "hypotheses": [],
            "vulnerabilities": [],
            "status": "running",
        }
    )
    assert result["status"] == "success"
    assert result["exploit_plan"]["strategy"] == "ret2win"
    assert result["exploit_plan"]["local_only"] is True
    assert result["hypotheses"][0]["status"] == "proposed"
    assert result["vulnerabilities"][0]["exploitability"] == "confirmed_rip_control"
    assert result["vulnerabilities"][0]["observation_ids"] == ["gdb-1"]


def test_pwn_subgraph_requires_probe_evidence_before_format_plan():
    candidate = analysis(dangerous=False, win=False)
    candidate["symbols"] = [{"name": "printf", "address": 4198448, "imported": True}]
    result = build_pwn_subgraph().invoke(
        {"analysis": candidate, "findings": {"format_string_controlled": True,
         "observation_ids": ["probe-1"]}, "hypotheses": [], "vulnerabilities": [],
         "status": "running"}
    )
    assert result["status"] == "waiting_for_user"


def test_pwn_subgraph_plans_verified_format_read_and_write():
    candidate = analysis(dangerous=False, win=False)
    candidate["symbols"] = [
        {"name": "printf", "address": 4198448, "imported": True},
        {"name": "authenticated", "address": 4210756, "imported": False},
    ]
    base_findings = {"format_string_controlled": True, "format_argument_index": 6,
                     "observation_ids": ["probe-1"]}
    read_result = build_pwn_subgraph().invoke(
        {"analysis": candidate, "findings": base_findings, "hypotheses": [],
         "vulnerabilities": [], "status": "running"}
    )
    assert read_result["exploit_plan"]["strategy"] == "format_string_read"
    write_result = build_pwn_subgraph().invoke(
        {"analysis": candidate, "findings": {**base_findings,
         "write_primitive_verified": True, "write_target_symbol": "authenticated",
         "write_target_value": 0x1337}, "hypotheses": [], "vulnerabilities": [],
         "status": "running"}
    )
    assert write_result["exploit_plan"]["strategy"] == "format_string_write"


def test_pwn_subgraph_waits_when_observations_do_not_support_a_candidate():
    result = build_pwn_subgraph().invoke(
        {
            "analysis": analysis(dangerous=False, win=False),
            "hypotheses": [],
            "vulnerabilities": [],
            "status": "running",
        }
    )
    assert result["status"] == "waiting_for_user"
    assert result["current_stage"] == "pwn_hypothesize"


def test_parent_graph_accepts_pwn_subgraph_adapter():
    state = initial_state("pwn-parent", challenge())
    state["pwn_analysis"] = analysis()
    state["pwn_findings"] = findings()
    state["local_result"] = {"success": True}
    state["evidence"] = [evidence()]
    graph = build_parent_graph(domain_node=make_parent_pwn_node())

    result = graph.invoke(state)

    assert result["status"] == "success"
    assert result["exploit_plan"]["strategy"] == "ret2win"
    assert len(result["hypotheses"]) == 1
    assert len(result["vulnerabilities"]) == 1


def test_parent_adapter_does_not_duplicate_existing_append_only_state():
    state = initial_state("pwn-no-duplication", challenge())
    state["pwn_analysis"] = analysis()
    state["pwn_findings"] = findings()
    state["hypotheses"] = [{"hypothesis_id": "existing"}]
    state["local_result"] = {"success": True}
    state["evidence"] = [evidence()]
    result = build_parent_graph(domain_node=make_parent_pwn_node()).invoke(state)
    assert [item["hypothesis_id"] for item in result["hypotheses"]] == [
        "existing",
        "pwn-stack-input",
    ]


def test_parent_adapter_is_idempotent_across_graph_reinvocation():
    state = initial_state("pwn-replay", challenge())
    state["pwn_analysis"] = analysis()
    state["pwn_findings"] = findings()
    state["local_result"] = {"success": True}
    state["evidence"] = [evidence()]
    graph = build_parent_graph(domain_node=make_parent_pwn_node())
    first = graph.invoke(state)
    second = graph.invoke(first)
    assert len(second["hypotheses"]) == 1
    assert len(second["vulnerabilities"]) == 1


class InspectingRunner:
    def __init__(self, root: Path):
        self.workspace_root = root
        self.policy = SandboxPolicy(image="ctf-agent-pwn:0.1.0")

    def execute(self, request):
        logs = self.workspace_root / request.run_id / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        stdout = logs / "inspect.stdout"
        stderr = logs / "inspect.stderr"
        metadata = logs / "inspect.json"
        import json

        stdout.write_text(json.dumps(analysis()), encoding="utf-8")
        stderr.write_text("", encoding="utf-8")
        metadata.write_text("{}", encoding="utf-8")
        return ExecutionResult(
            execution_id="inspect-1",
            status="success",
            command=request.command,
            exit_code=0,
            duration_ms=1,
            stdout_path=stdout,
            stderr_path=stderr,
            metadata_path=metadata,
        )


def test_tool_backed_parent_node_hashes_and_records_observation(tmp_path: Path):
    run_root = tmp_path / "tool-backed"
    binary = run_root / "input" / "prob"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"ELF fixture")
    state = initial_state("tool-backed", challenge())
    node = make_tool_backed_parent_pwn_node(PwnToolRunner(InspectingRunner(tmp_path)), "input/prob")

    result = node(state)

    assert result["status"] == "waiting_for_user"
    assert result["artifacts"][0]["sha256"]
    assert result["observations"][0]["tool_name"] == "pwn.inspect_elf"
    assert result["hypotheses"][0]["status"] == "proposed"
