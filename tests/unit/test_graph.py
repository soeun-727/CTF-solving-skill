import uuid

from ctf_agent.graph import build_parent_graph, build_test_graph
from ctf_agent.state import initial_state


def challenge(*, remote: bool = False) -> dict:
    return {
        "challenge_id": "graph-pwn",
        "category": "pwn",
        "remote": (
            {"enabled": True, "host": "ctf.example", "port": 31337}
            if remote
            else {"enabled": False, "host": None, "port": None}
        ),
    }


def verified_evidence() -> dict:
    return {
        "evidence_id": "e1",
        "evidence_type": "target_function",
        "source_attempt_id": "a1",
        "value": "win reached",
        "verified": True,
    }


def test_graph_stops_at_domain_checkpoint_until_stage_6_exists():
    result = build_parent_graph().invoke(initial_state("waiting", challenge()))
    assert result["status"] == "waiting_for_user"
    assert result["current_stage"] == "domain_analysis"
    assert result["environment"]["network"] == "none"


def test_local_happy_path_skips_remote_and_generates_summary():
    state = initial_state("local-success", challenge())
    state["vulnerabilities"] = [{"vulnerability_id": "v1"}]
    state["exploit_plan"] = {"strategy": "ret2win"}
    state["local_result"] = {"success": True}
    state["evidence"] = [verified_evidence()]

    result = build_parent_graph().invoke(state)

    assert result["status"] == "success"
    assert result["current_stage"] == "generate_writeup"
    assert result["writeup_result"]["remote_success"] is None


def test_remote_happy_path_requires_allowlist_and_local_success():
    state = initial_state("remote-success", challenge(remote=True))
    state["allowlist"] = [{"host": "ctf.example", "port": 31337}]
    state["vulnerabilities"] = [{"vulnerability_id": "v1"}]
    state["exploit_plan"] = {"strategy": "ret2win"}
    state["local_result"] = {"success": True}
    state["remote_result"] = {"success": True, "flag_result": {"flag": "DH{test}"}}
    state["evidence"] = [verified_evidence()]

    result = build_parent_graph().invoke(state)

    assert result["status"] == "success"
    assert result["flag_result"]["flag"] == "DH{test}"


def test_invalid_remote_is_blocked_before_ingest():
    state = initial_state("blocked", challenge(remote=True))
    result = build_parent_graph().invoke(state)
    assert result["status"] == "blocked"
    assert result["current_stage"] == "authorize"
    assert "environment" not in result


def test_recoverable_local_failure_stops_at_assisted_diagnosis():
    state = initial_state("local-retry", challenge())
    state["vulnerabilities"] = [{"vulnerability_id": "v1"}]
    state["exploit_plan"] = {"strategy": "ret2win"}
    state["local_attempts"] = 1
    state["local_result"] = {
        "success": False,
        "failure_type": "implementation",
        "summary": "payload offset is wrong",
        "retry_from": "build_exploit",
    }

    result = build_parent_graph().invoke(state)

    assert result["status"] == "waiting_for_user"
    assert result["current_stage"] == "diagnose_failure"
    assert result["retry_from"] == "build_exploit"
    assert result["errors"][-1]["recoverable"] is True


def test_exhausted_local_retry_budget_generates_failure_summary():
    state = initial_state("local-exhausted", challenge())
    state["vulnerabilities"] = [{"vulnerability_id": "v1"}]
    state["exploit_plan"] = {"strategy": "ret2win"}
    state["local_attempts"] = state["max_local_attempts"]
    state["local_result"] = {"success": False, "summary": "still failing"}

    result = build_parent_graph().invoke(state)

    assert result["status"] == "failed"
    assert result["current_stage"] == "generate_writeup"
    assert result["errors"][-1]["recoverable"] is False


def test_in_memory_checkpointer_records_thread_state():
    graph = build_test_graph()
    thread_id = uuid.uuid4().hex
    config = {"configurable": {"thread_id": thread_id}}
    result = graph.invoke(initial_state("checkpoint", challenge()), config)
    snapshot = graph.get_state(config)
    assert snapshot.values["current_stage"] == result["current_stage"]
    assert snapshot.values["status"] == "waiting_for_user"
