"""Evidence-gated introductory Rev subgraph."""

import operator
from collections.abc import Callable
from typing import Annotated, Any, Literal

from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from ...state import CTFState
from .models import RevAnalysis


class RevState(TypedDict, total=False):
    analysis: dict[str, Any]
    findings: dict[str, Any]
    hypotheses: Annotated[list[dict[str, Any]], operator.add]
    vulnerabilities: Annotated[list[dict[str, Any]], operator.add]
    exploit_plan: dict[str, Any]
    status: Literal["running", "waiting_for_user", "success", "failed"]
    current_stage: str


def inspect_rev(state: RevState) -> dict:
    if not state.get("analysis"):
        return {"status": "waiting_for_user", "current_stage": "rev_inspect"}
    analysis = RevAnalysis.model_validate(state["analysis"])
    return {"analysis": analysis.model_dump(mode="json"), "status": "running",
            "current_stage": "rev_inspect"}


def hypothesize_rev(state: RevState) -> dict:
    analysis = RevAnalysis.model_validate(state["analysis"])
    comparison_imports = sorted(set(analysis.imports) & {"strcmp", "strncmp", "memcmp"})
    if not comparison_imports:
        return {"status": "waiting_for_user", "current_stage": "rev_hypothesize"}
    findings = state.get("findings", {})
    observations = list(findings.get("observation_ids", []))
    hypothesis = {"hypothesis_id": "rev-direct-comparison", "statement":
                  f"input may be checked by {', '.join(comparison_imports)}",
                  "evidence_ids": [], "confidence": 0.45, "status": "proposed",
                  "validation_method": "trace comparison operands and validate one bounded local input"}
    vulnerabilities = []
    if findings.get("comparison_operands_verified") is True and observations:
        vulnerabilities.append({"vulnerability_id": "rev-verification-bypass-candidate",
                                "vulnerability_type": "direct_input_comparison",
                                "location": str(findings.get("call_site", comparison_imports[0])),
                                "description": "recorded analysis verifies the compared input and constant",
                                "observation_ids": observations,
                                "hypothesis_ids": ["rev-direct-comparison"],
                                "exploitability": "candidate_input_derived", "confidence": 0.9})
    return {"hypotheses": [hypothesis], "vulnerabilities": vulnerabilities,
            "status": "running" if vulnerabilities else "waiting_for_user",
            "current_stage": "rev_hypothesize"}


def plan_rev(state: RevState) -> dict:
    findings = state.get("findings", {})
    candidate = findings.get("candidate_input")
    if (not isinstance(candidate, str) or not candidate or len(candidate.encode("utf-8")) > 256
            or not findings.get("observation_ids")):
        return {"status": "waiting_for_user", "current_stage": "rev_plan"}
    return {"exploit_plan": {"strategy": "direct_input_recovery",
                             "candidate_input": candidate,
                             "prerequisites": ["use only the recorded comparison operands",
                                               "validate once inside the local Docker Sandbox",
                                               "require the configured success marker"],
                             "local_only": True},
            "status": "success", "current_stage": "rev_plan"}


def build_rev_subgraph():
    builder = StateGraph(RevState)
    builder.add_node("rev_inspect", inspect_rev)
    builder.add_node("rev_hypothesize", hypothesize_rev)
    builder.add_node("rev_plan", plan_rev)
    builder.add_edge(START, "rev_inspect")
    builder.add_conditional_edges("rev_inspect", _continue_to("rev_hypothesize"))
    builder.add_conditional_edges("rev_hypothesize", _continue_to("rev_plan"))
    builder.add_edge("rev_plan", END)
    return builder.compile(name="ctf-rev")


def _continue_to(next_node: str) -> Callable[[RevState], str]:
    def route(state: RevState) -> str:
        return next_node if state.get("status") == "running" else END

    return route


def make_parent_rev_node(rev_graph=None):
    graph = rev_graph or build_rev_subgraph()

    def parent_rev_node(state: CTFState) -> dict:
        result = graph.invoke({"analysis": state.get("rev_analysis", {}),
                               "findings": state.get("rev_findings", {}),
                               "hypotheses": [], "vulnerabilities": [], "status": "running"})
        existing_h = {item.get("hypothesis_id") for item in state.get("hypotheses", [])}
        existing_v = {item.get("vulnerability_id") for item in state.get("vulnerabilities", [])}
        deltas = {"hypotheses": [item for item in result.get("hypotheses", [])
                                  if item.get("hypothesis_id") not in existing_h],
                  "vulnerabilities": [item for item in result.get("vulnerabilities", [])
                                      if item.get("vulnerability_id") not in existing_v]}
        if result.get("status") != "success":
            return {**deltas, "status": result.get("status", "waiting_for_user"),
                    "current_stage": result.get("current_stage", "rev_inspect")}
        return {**deltas, "exploit_plan": result["exploit_plan"], "status": "running",
                "current_stage": "domain_analysis"}

    return parent_rev_node
