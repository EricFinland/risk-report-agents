"""LangGraph wiring: START -> prioritize -> report -> END.

Integration point for the team orchestrator. In the full pipeline these two
nodes come after the human approval gate (recon -> classification -> HUMAN
APPROVAL -> prioritize -> report). Each node:

- checks the kill switch before doing anything;
- reads only from its own workspace's `in/` folder and writes only to its
  `out/` folder (the reporter's input is copied in by the prioritize node, so
  the reporter never sees the approved-findings document or anything else);
- passes paths and counts through graph state, never document contents, so
  no agent's context leaks into another's.

The graph is built fresh for every run and has no checkpointer, so nothing
from one run is visible in the next.
"""

from __future__ import annotations

import shutil
from datetime import datetime
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from riskreport.config import Settings
from riskreport.killswitch import check_not_killed
from riskreport.pipeline import PRIORITIZED_NAME, prioritize_file, report_file
from riskreport.workspace import Workspace, create

PRIORITIZE_NODE = "prioritize"
REPORT_NODE = "report"


class RunState(TypedDict, total=False):
    run_id: str
    now: datetime | None
    prioritized_path: str
    report_path: str
    tier_counts: dict[str, int]


def _workspace(settings: Settings, run_id: str, agent: str) -> Workspace:
    root = settings.workspace_root / run_id / agent
    return Workspace(root=root, run_id=run_id, agent=agent)


def build_graph(settings: Settings) -> CompiledStateGraph:
    def prioritize_node(state: RunState) -> dict:
        check_not_killed(settings.state_dir, PRIORITIZE_NODE)
        ws = _workspace(settings, state["run_id"], "prioritizer")
        out = ws.path(f"out/{PRIORITIZED_NAME}")
        result = prioritize_file(
            ws.path("in/approved_findings.json"),
            out,
            max_bytes=settings.max_input_bytes,
            now=state.get("now"),
        )
        # Hand-off: the reporter gets the prioritized file and nothing else.
        reporter = create(settings.workspace_root, state["run_id"], "reporter")
        shutil.copyfile(out, reporter.path(f"in/{PRIORITIZED_NAME}"))
        return {
            "prioritized_path": str(out),
            "tier_counts": {c.tier: c.count for c in result.tier_counts},
        }

    def report_node(state: RunState) -> dict:
        check_not_killed(settings.state_dir, REPORT_NODE)
        ws = _workspace(settings, state["run_id"], "reporter")
        out = ws.path("out/DRAFT_report.md")
        report_file(
            ws.path(f"in/{PRIORITIZED_NAME}"),
            out,
            report_id=f"RPT-{state['run_id']}",
            max_bytes=settings.max_input_bytes,
            now=state.get("now"),
        )
        return {"report_path": str(out)}

    graph = StateGraph(RunState)
    graph.add_node(PRIORITIZE_NODE, prioritize_node)
    graph.add_node(REPORT_NODE, report_node)
    graph.add_edge(START, PRIORITIZE_NODE)
    graph.add_edge(PRIORITIZE_NODE, REPORT_NODE)
    graph.add_edge(REPORT_NODE, END)
    return graph.compile()
