"""Derive explicit success criteria from validated challenge input."""

from ..state import CTFState


def define_success(state: CTFState) -> dict:
    return {
        "success_criteria": {
            "flag_patterns": state["challenge"]["flag_patterns"],
            "local_evidence_types": [
                "flag",
                "shell",
                "target_function",
                "instruction_pointer",
                "file_read",
            ],
        },
        "current_stage": "define_success",
        "status": "running",
    }

