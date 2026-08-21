from ctf_agent.domains.web import build_web_subgraph, make_parent_web_node


def findings(verified=False):
    result = {"authorization_boundary_observed": True, "endpoint": "/admin",
              "observation_ids": ["http-1"]}
    if verified:
        result.update({"authorization_bypass_verified": True,
                       "verified_request_path": "/admin?debug=1"})
    return result


def test_web_subgraph_stops_at_unverified_hypothesis():
    result = build_web_subgraph().invoke(
        {"findings": findings(), "hypotheses": [], "vulnerabilities": [], "status": "running"})
    assert result["status"] == "waiting_for_user"
    assert result["vulnerabilities"] == []


def test_web_subgraph_plans_verified_local_bypass():
    result = build_web_subgraph().invoke(
        {"findings": findings(True), "hypotheses": [], "vulnerabilities": [], "status": "running"})
    assert result["status"] == "success"
    assert result["exploit_plan"]["strategy"] == "parameter_authorization_bypass"
    assert result["exploit_plan"]["local_only"] is True


def test_parent_web_adapter_returns_parent_running_status():
    result = make_parent_web_node()({"web_findings": findings(True), "hypotheses": [],
                                     "vulnerabilities": []})
    assert result["status"] == "running"
    assert result["exploit_plan"]["verified_request_path"] == "/admin?debug=1"
