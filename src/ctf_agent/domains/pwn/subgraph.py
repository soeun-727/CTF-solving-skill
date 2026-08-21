"""Observation-driven Pwn MVP subgraph without an LLM-provider dependency."""

import operator
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from ...state import CTFState
from ...tools import inspect_file
from .models import ELFAnalysis
from .tools import PwnToolRunner


class PwnState(TypedDict, total=False):
    analysis: dict[str, Any]
    findings: dict[str, Any]
    hypotheses: Annotated[list[dict[str, Any]], operator.add]
    vulnerabilities: Annotated[list[dict[str, Any]], operator.add]
    exploit_plan: dict[str, Any]
    status: Literal["running", "waiting_for_user", "success", "failed"]
    current_stage: str


def inspect_pwn(state: PwnState) -> dict:
    if not state.get("analysis"):
        return {"status": "waiting_for_user", "current_stage": "pwn_inspect"}
    analysis = ELFAnalysis.model_validate(state["analysis"])
    if analysis.architecture not in {"amd64", "x86-64"} or analysis.bits != 64:
        return {"status": "failed", "current_stage": "pwn_inspect"}
    return {
        "analysis": analysis.model_dump(mode="json"),
        "status": "running",
        "current_stage": "pwn_inspect",
    }


def generate_pwn_hypotheses(state: PwnState) -> dict:
    analysis = ELFAnalysis.model_validate(state["analysis"])
    names = {symbol.name.split("@", 1)[0] for symbol in analysis.symbols}
    findings = state.get("findings", {})
    observation_ids = list(findings.get("observation_ids", []))
    hypotheses: list[dict[str, Any]] = []
    vulnerabilities: list[dict[str, Any]] = []

    dangerous = sorted(names & {"gets", "strcpy", "strcat", "sprintf", "scanf", "__isoc99_scanf"})
    if dangerous:
        hypotheses.append(
            {
                "hypothesis_id": "pwn-stack-input",
                "statement": f"unbounded stack input may be reachable through: {', '.join(dangerous)}",
                "evidence_ids": [],
                "confidence": 0.55,
                "status": "proposed",
                "validation_method": "use a bounded cyclic input and verify instruction-pointer control",
            }
        )
        if findings.get("stack_input_reachable"):
            vulnerabilities.append(
                {
                    "vulnerability_id": "pwn-stack-overflow-candidate",
                    "vulnerability_type": "stack_buffer_overflow_candidate",
                    "location": str(findings.get("call_site", ", ".join(dangerous))),
                    "description": "dynamic evidence confirms attacker-controlled stack input reachability",
                    "observation_ids": observation_ids,
                    "hypothesis_ids": ["pwn-stack-input"],
                    "exploitability": (
                        "confirmed_rip_control"
                        if findings.get("instruction_pointer_control")
                        else "reachability_confirmed"
                    ),
                    "confidence": 0.9 if findings.get("instruction_pointer_control") else 0.7,
                }
            )

    format_symbols = sorted(names & {"printf", "fprintf", "sprintf", "snprintf"})
    if format_symbols:
        hypotheses.append(
            {
                "hypothesis_id": "pwn-format-string",
                "statement": "a user-controlled format string may reach a printf-family function",
                "evidence_ids": [],
                "confidence": 0.3,
                "status": "proposed",
                "validation_method": "trace the format argument and test harmless positional specifiers",
            }
        )
        if findings.get("format_string_controlled"):
            vulnerabilities.append(
                {
                    "vulnerability_id": "pwn-format-string-candidate",
                    "vulnerability_type": "format_string_candidate",
                    "location": str(findings.get("call_site", ", ".join(format_symbols))),
                    "description": "dynamic tracing confirms user control of the format argument",
                    "observation_ids": observation_ids,
                    "hypothesis_ids": ["pwn-format-string"],
                    "exploitability": "controlled_format_confirmed",
                    "confidence": 0.8,
                }
            )

    if not hypotheses:
        return {
            "status": "waiting_for_user",
            "current_stage": "pwn_hypothesize",
        }
    status = "running" if vulnerabilities else "waiting_for_user"
    return {
        "hypotheses": hypotheses,
        "vulnerabilities": vulnerabilities,
        "status": status,
        "current_stage": "pwn_hypothesize",
    }


def plan_pwn_exploit(state: PwnState) -> dict:
    analysis = ELFAnalysis.model_validate(state["analysis"])
    findings = state.get("findings", {})
    symbol_names = {symbol.name for symbol in analysis.symbols}
    win_symbols = sorted(name for name in symbol_names if name.lower() in {"win", "get_shell", "shell"})
    vulnerability_types = {
        item.get("vulnerability_type") for item in state.get("vulnerabilities", [])
    }
    stack_control = (
        "stack_buffer_overflow_candidate" in vulnerability_types
        and findings.get("instruction_pointer_control") is True
        and isinstance(findings.get("offset"), int)
        and findings["offset"] >= 0
    )
    mitigations_satisfied = (
        (not analysis.protections.canary or findings.get("canary_bypass_verified") is True)
        and (not analysis.protections.pie or findings.get("pie_base_verified") is True)
    )
    format_control = (
        "format_string_candidate" in vulnerability_types
        and findings.get("format_string_controlled") is True
        and type(findings.get("format_argument_index")) is int
        and 1 <= findings["format_argument_index"] <= 32
        and bool(findings.get("observation_ids"))
    )
    format_write = (
        format_control
        and findings.get("write_primitive_verified") is True
        and isinstance(findings.get("write_target_symbol"), str)
        and findings["write_target_symbol"] in symbol_names
        and type(findings.get("write_target_value")) is int
        and 0 <= findings["write_target_value"] <= 0xFFFFFFFF
    )
    if format_write:
        strategy = "format_string_write"
        prerequisites = [
            f"use verified positional argument index: {findings['format_argument_index']}",
            f"write verified value {findings['write_target_value']:#x} to observed symbol: {findings['write_target_symbol']}",
            "retain the 4096-byte payload bound and verify the local success marker",
        ]
    elif format_control:
        strategy = "format_string_read"
        prerequisites = [
            f"use verified positional argument index: {findings['format_argument_index']}",
            "limit disclosure to explicitly selected positional reads",
            "collect local evidence before attempting a write",
        ]
    elif stack_control and mitigations_satisfied and win_symbols:
        strategy = "ret2win"
        prerequisites = [
            f"use verified RIP offset: {findings['offset']}",
            f"use observed target symbol: {win_symbols[0]}",
            "verify ABI stack alignment locally",
        ]
    elif stack_control and mitigations_satisfied:
        strategy = "basic_rop_candidate"
        prerequisites = [
            f"use verified RIP offset: {findings['offset']}",
            "identify a controlled call target",
            "confirm ABI alignment",
        ]
    else:
        return {"status": "waiting_for_user", "current_stage": "pwn_plan"}
    return {
        "exploit_plan": {
            "strategy": strategy,
            "prerequisites": prerequisites,
            "local_only": True,
            "protection_context": analysis.protections.model_dump(mode="json"),
        },
        "status": "success",
        "current_stage": "pwn_plan",
    }


def _continue_to(next_node: str) -> Callable[[PwnState], str]:
    def route(state: PwnState) -> str:
        return next_node if state.get("status") == "running" else END

    return route


def build_pwn_subgraph():
    builder = StateGraph(PwnState)
    builder.add_node("pwn_inspect", inspect_pwn)
    builder.add_node("pwn_hypothesize", generate_pwn_hypotheses)
    builder.add_node("pwn_plan", plan_pwn_exploit)
    builder.add_edge(START, "pwn_inspect")
    builder.add_conditional_edges("pwn_inspect", _continue_to("pwn_hypothesize"))
    builder.add_conditional_edges("pwn_hypothesize", _continue_to("pwn_plan"))
    builder.add_edge("pwn_plan", END)
    return builder.compile(name="ctf-pwn")


def make_parent_pwn_node(pwn_graph=None):
    """Adapt isolated Pwn state to append-only parent state without duplicating reducers."""

    graph = pwn_graph or build_pwn_subgraph()

    def parent_pwn_node(state: CTFState) -> dict:
        result = graph.invoke(
            PwnState(
                analysis=state.get("pwn_analysis", {}),
                findings=state.get("pwn_findings", {}),
                hypotheses=[],
                vulnerabilities=[],
                status="running",
                current_stage="pwn_inspect",
            )
        )
        existing_hypotheses = {
            item.get("hypothesis_id") for item in state.get("hypotheses", [])
        }
        existing_vulnerabilities = {
            item.get("vulnerability_id") for item in state.get("vulnerabilities", [])
        }
        deltas = {
            "hypotheses": [
                item
                for item in result.get("hypotheses", [])
                if item.get("hypothesis_id") not in existing_hypotheses
            ],
            "vulnerabilities": [
                item
                for item in result.get("vulnerabilities", [])
                if item.get("vulnerability_id") not in existing_vulnerabilities
            ],
        }
        if result.get("status") != "success":
            return {
                **deltas,
                "current_stage": result.get("current_stage", "domain_analysis"),
                "status": "waiting_for_user" if result.get("status") != "failed" else "failed",
            }
        return {
            **deltas,
            "exploit_plan": result["exploit_plan"],
            "current_stage": "domain_analysis",
            "status": "running",
        }

    return parent_pwn_node


def make_tool_backed_parent_pwn_node(tool_runner: PwnToolRunner, binary_path: str):
    """Inspect and hash a local artifact before invoking the observation-only Pwn subgraph."""

    adapter = make_parent_pwn_node()

    def tool_backed_node(state: CTFState) -> dict:
        if state.get("pwn_analysis"):
            return adapter(state)
        run_id = state["run_id"]
        artifact = inspect_file(
            Path(run_id) / binary_path,
            tool_runner.runner.workspace_root,
            artifact_type="elf",
            created_by="pwn.inspect_elf",
        )
        analysis, execution = tool_runner.inspect_elf(run_id, binary_path)
        observation_id = f"pwn-inspect-{execution.execution_id}"
        observation = {
            "observation_id": observation_id,
            "stage": "domain_analysis",
            "tool_name": "pwn.inspect_elf",
            "command": list(execution.command),
            "summary": (
                f"observed {analysis.architecture} {analysis.bits}-bit ELF; "
                f"PIE={analysis.protections.pie}, NX={analysis.protections.nx}, "
                f"canary={analysis.protections.canary}, RELRO={analysis.protections.relro}"
            ),
            "raw_output_path": str(execution.metadata_path),
            "exit_code": execution.exit_code,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        enriched = dict(state)
        enriched["pwn_analysis"] = analysis.model_dump(mode="json")
        result = adapter(enriched)
        existing_hashes = {item.get("sha256") for item in state.get("artifacts", [])}
        result.update(
            {
                "pwn_analysis": analysis.model_dump(mode="json"),
                "artifacts": (
                    [] if artifact.sha256 in existing_hashes else [artifact.model_dump(mode="json")]
                ),
                "observations": [observation],
            }
        )
        return result

    return tool_backed_node
