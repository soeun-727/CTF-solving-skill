"""Evidence-gated introductory Web challenge subgraph."""

import operator
from collections.abc import Callable
from typing import Annotated, Any, Literal

from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from ...state import CTFState


class WebState(TypedDict, total=False):
    findings: dict[str, Any]
    hypotheses: Annotated[list[dict[str, Any]], operator.add]
    vulnerabilities: Annotated[list[dict[str, Any]], operator.add]
    exploit_plan: dict[str, Any]
    status: Literal["running", "waiting_for_user", "success", "failed"]
    current_stage: str


def hypothesize_web(state: WebState) -> dict:
    findings = state.get("findings", {})
    observations = list(findings.get("observation_ids", []))
    if not findings.get("authorization_boundary_observed"):
        return {"status": "waiting_for_user", "current_stage": "web_hypothesize"}
    hypothesis = {"hypothesis_id": "web-authz-boundary", "statement":
                  "a client-controlled value may influence an authorization decision",
                  "evidence_ids": [], "confidence": 0.45, "status": "proposed",
                  "validation_method": "replay one bounded session with and without the candidate parameter"}
    vulnerabilities = []
    if findings.get("authorization_bypass_verified") is True and observations:
        vulnerabilities.append({"vulnerability_id": "web-parameter-authz-bypass",
                                "vulnerability_type": "authorization_bypass_candidate",
                                "location": str(findings.get("endpoint", "/")),
                                "description": "recorded local responses verify a parameter-dependent authorization bypass",
                                "observation_ids": observations,
                                "hypothesis_ids": ["web-authz-boundary"],
                                "exploitability": "local_bypass_verified", "confidence": 0.95})
    return {"hypotheses": [hypothesis], "vulnerabilities": vulnerabilities,
            "status": "running" if vulnerabilities else "waiting_for_user",
            "current_stage": "web_hypothesize"}


def plan_web(state: WebState) -> dict:
    findings = state.get("findings", {})
    path = findings.get("verified_request_path")
    if (not isinstance(path, str) or not path.startswith("/") or "://" in path
            or not findings.get("observation_ids")):
        return {"status": "waiting_for_user", "current_stage": "web_plan"}
    return {"exploit_plan": {"strategy": "parameter_authorization_bypass",
                             "verified_request_path": path,
                             "prerequisites": ["preserve the verified local session sequence",
                                               "send only the recorded relative request path",
                                               "require the configured success marker"],
                             "local_only": True},
            "status": "success", "current_stage": "web_plan"}


def _continue_to(next_node: str) -> Callable[[WebState], str]:
    def route(state: WebState) -> str:
        return next_node if state.get("status") == "running" else END

    return route


def build_web_subgraph():
    builder = StateGraph(WebState)
    builder.add_node("web_hypothesize", hypothesize_web)
    builder.add_node("web_plan", plan_web)
    builder.add_edge(START, "web_hypothesize")
    builder.add_conditional_edges("web_hypothesize", _continue_to("web_plan"))
    builder.add_edge("web_plan", END)
    return builder.compile(name="ctf-web")


def make_parent_web_node(web_graph=None):
    graph = web_graph or build_web_subgraph()

    def parent_web_node(state: CTFState) -> dict:
        result = graph.invoke({"findings": state.get("web_findings", {}), "hypotheses": [],
                               "vulnerabilities": [], "status": "running"})
        existing_h = {item.get("hypothesis_id") for item in state.get("hypotheses", [])}
        existing_v = {item.get("vulnerability_id") for item in state.get("vulnerabilities", [])}
        deltas = {"hypotheses": [item for item in result.get("hypotheses", [])
                                  if item.get("hypothesis_id") not in existing_h],
                  "vulnerabilities": [item for item in result.get("vulnerabilities", [])
                                      if item.get("vulnerability_id") not in existing_v]}
        if result.get("status") != "success":
            return {**deltas, "status": result.get("status", "waiting_for_user"),
                    "current_stage": result.get("current_stage", "web_hypothesize")}
        return {**deltas, "exploit_plan": result["exploit_plan"], "status": "running",
                "current_stage": "domain_analysis"}

    return parent_web_node
