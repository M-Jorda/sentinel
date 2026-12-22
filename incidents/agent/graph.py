"""The same agent as `loop.py`, expressed as a LangGraph state graph.

    START -> decide --(tool)--> act ----> decide
                |  \\--(final)--> check --(retry)--> decide
                |                  \\--(done)--> END
                \\--(invalid answer)--> decide     \\--(failed / budget)--> END

Compared with the hand-written loop: the control flow is declared (nodes + edges) instead of
being `while`/`if`; the step logic (`decide`, `act`, `check`, `route_*`) is shared and
identical. What the framework adds here: a visible graph, a recursion limit, and hooks for
checkpoints / streaming. What it costs: a dependency and one more concept. The state is a
single `AgentRun` mutated in place, so nodes return `{}` (no state update); that is not the
usual LangGraph style (immutable state + reducers) but keeps both versions identical.
"""

from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from llm.base import LLMClient

from ..models import Detection
from .loop import (
    MAX_STEPS,
    AgentRun,
    act,
    check,
    decide,
    route_after_check,
    route_after_decide,
    start_run,
)


class GraphState(TypedDict):
    run: AgentRun


def _decide_node(state: GraphState) -> dict:
    decide(state["run"])
    return {}


def _act_node(state: GraphState) -> dict:
    act(state["run"])
    return {}


def _check_node(state: GraphState) -> dict:
    check(state["run"])
    return {}


def build_graph():
    graph = StateGraph(GraphState)
    graph.add_node("decide", _decide_node)
    graph.add_node("act", _act_node)
    graph.add_node("check", _check_node)

    graph.add_edge(START, "decide")
    graph.add_conditional_edges(
        "decide",
        lambda state: route_after_decide(state["run"]),
        {"act": "act", "check": "check", "decide": "decide", "end": END},
    )
    graph.add_edge("act", "decide")
    graph.add_conditional_edges(
        "check",
        lambda state: route_after_check(state["run"]),
        {"decide": "decide", "end": END},
    )
    return graph.compile()


def drive_graph(run: AgentRun) -> None:
    # Each LLM call crosses at most 2 nodes; the limit is a safety net above MAX_STEPS * 2.
    build_graph().invoke({"run": run}, {"recursion_limit": MAX_STEPS * 2 + 5})


def run_agent_graph(detection: Detection, client: LLMClient) -> AgentRun:
    run = start_run(detection, client)
    drive_graph(run)
    return run
