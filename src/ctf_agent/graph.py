"""Construction of the provider-neutral parent CTF workflow."""

from collections.abc import Callable

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph

from .nodes import (
    authorize,
    build_exploit,
    define_success,
    diagnose_failure,
    domain_analysis,
    generate_writeup,
    ingest,
    inspect,
    remote_checkpoint,
    setup_local,
    validate_local,
    validate_remote,
)
from .routes import after_remote_checkpoint, after_validate_local, after_validate_remote, stop_or
from .state import CTFState


def build_parent_graph(
    *,
    checkpointer: BaseCheckpointSaver | None = None,
    domain_node: Callable[[CTFState], dict] = domain_analysis,
):
    """Compile the stage-5 parent graph with optional persistence."""

    builder = StateGraph(CTFState)
    builder.add_node("authorize", authorize)
    builder.add_node("ingest", ingest)
    builder.add_node("inspect", inspect)
    builder.add_node("define_success", define_success)
    builder.add_node("setup_local", setup_local)
    builder.add_node("domain_analysis", domain_node)
    builder.add_node("build_exploit", build_exploit)
    builder.add_node("validate_local", validate_local)
    builder.add_node("remote_checkpoint", remote_checkpoint)
    builder.add_node("validate_remote", validate_remote)
    builder.add_node("diagnose_failure", diagnose_failure)
    builder.add_node("generate_writeup", generate_writeup)

    builder.add_edge(START, "authorize")
    builder.add_conditional_edges("authorize", stop_or("ingest"))
    builder.add_edge("ingest", "inspect")
    builder.add_edge("inspect", "define_success")
    builder.add_edge("define_success", "setup_local")
    builder.add_edge("setup_local", "domain_analysis")
    builder.add_conditional_edges("domain_analysis", stop_or("build_exploit"))
    builder.add_conditional_edges("build_exploit", stop_or("validate_local"))
    builder.add_conditional_edges("validate_local", after_validate_local)
    builder.add_conditional_edges("remote_checkpoint", after_remote_checkpoint)
    builder.add_conditional_edges("validate_remote", after_validate_remote)
    builder.add_edge("diagnose_failure", END)
    builder.add_edge("generate_writeup", END)
    return builder.compile(checkpointer=checkpointer, name="ctf-parent")


def build_test_graph():
    """Compile an in-memory checkpointed graph for tests and local development."""

    return build_parent_graph(checkpointer=InMemorySaver())
