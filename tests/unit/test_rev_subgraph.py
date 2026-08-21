from ctf_agent.domains.rev import build_rev_subgraph, make_parent_rev_node


def analysis():
    return {"path": "input/rev", "file_type": "ELF", "architecture": "amd64", "bits": 64,
            "endian": "little", "entrypoint": 4198400, "pie": False, "stripped": False,
            "imports": ["strcmp"], "symbols": ["main"],
            "strings": [{"value": "ORBIT-7391", "address": 4202500, "section": ".rodata"}]}


def test_rev_subgraph_stops_without_operand_evidence():
    result = build_rev_subgraph().invoke(
        {"analysis": analysis(), "hypotheses": [], "vulnerabilities": [], "status": "running"})
    assert result["status"] == "waiting_for_user"
    assert result["vulnerabilities"] == []


def test_rev_subgraph_plans_from_verified_comparison():
    result = build_rev_subgraph().invoke(
        {"analysis": analysis(), "findings": {"comparison_operands_verified": True,
         "candidate_input": "ORBIT-7391", "observation_ids": ["objdump-1"]},
         "hypotheses": [], "vulnerabilities": [], "status": "running"})
    assert result["status"] == "success"
    assert result["exploit_plan"]["strategy"] == "direct_input_recovery"
    assert result["exploit_plan"]["local_only"] is True


def test_parent_rev_adapter_returns_parent_running_status():
    result = make_parent_rev_node()({"rev_analysis": analysis(), "rev_findings": {
        "comparison_operands_verified": True, "candidate_input": "ORBIT-7391",
        "observation_ids": ["objdump-1"]}, "hypotheses": [], "vulnerabilities": []})
    assert result["status"] == "running"
    assert result["exploit_plan"]["candidate_input"] == "ORBIT-7391"
