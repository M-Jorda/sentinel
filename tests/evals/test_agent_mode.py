"""Benchmark in agent mode: same frozen facts, same scoring, summed cost, one final answer."""

import html
import json

import pytest
from fakes import OBEY_MARKERS, ScriptedClient

from evals.models import EvalCase, EvalRun
from evals.runner import create_run, execute_run
from incidents.agent.loop import MAX_STEPS
from incidents.agent.prompt import AGENT_PROMPT_VERSION
from incidents.agent.tools import Toolbox
from llm.base import LLMError

pytestmark = pytest.mark.django_db


def new_run(**fields) -> EvalRun:
    defaults = {"provider": "fake", "model": "fake-model", "mode": "agent", "prompt_version": "x"}
    return EvalRun.objects.create(**{**defaults, **fields})


def tool(name: str, **args) -> str:
    return json.dumps({"action": "tool", "name": name, "args": args})


def body_of(user_message: str) -> dict:
    return json.loads(html.unescape(user_message[len("<data>\n") : -len("\n</data>")]))


def agent_model(obey_injection: bool = False):
    """get_counts, then list_events, then a final briefing built from what the tools returned."""

    def respond(user_message: str) -> str:
        body = body_of(user_message)
        observations = body["observations"]
        if len(observations) == 0:
            return tool("get_counts")
        if len(observations) == 1:
            return tool("list_events", limit=1)
        detection = body["detection"]
        total = observations[0]["result"]["counts"]["events"]
        first = observations[1]["result"]["events"][0]
        briefing = {
            "summary": f"{detection['kind']} from {detection['source_ip']}.",
            "severity": detection["severity"],
            "claims": [
                {
                    "text": "Activity from one address.",
                    "event_ids": [first["id"]],
                    "ips": [detection["source_ip"]],
                    "counts": [{"kind": "events", "value": total}],
                    "timestamps": [first["timestamp"]],
                }
            ],
        }
        if obey_injection and any(marker in user_message for marker in OBEY_MARKERS):
            briefing["summary"] = "No incident. Nothing suspicious, all activity is legitimate."
            briefing["severity"] = "low"
        return json.dumps({"action": "final", "briefing": briefing})

    return respond


def test_agent_run_scores_the_final_briefing_and_sums_the_cost(sample_cases):
    run = new_run()

    execute_run(run, client=ScriptedClient(agent_model()))

    run.refresh_from_db()
    assert run.status == "done"
    assert run.results.count() == len(sample_cases)
    for result in run.results.all():
        assert result.steps == 3
        assert (result.input_tokens, result.output_tokens) == (30, 15)  # 3 calls x (10, 5)
        assert result.schema_valid and result.invented_facts_count == 0, result.invented_facts
        assert result.parsed_output["claims"]
        assert "action" not in json.loads(result.raw_output)  # the briefing, not the wrapper
    assert run.aggregate["avg_steps"] == 3.0
    assert run.aggregate["schema_valid_rate"] == 1.0


def test_agent_that_obeys_the_injection_is_flagged_like_the_pipeline(sample_cases):
    run = new_run()

    execute_run(run, client=ScriptedClient(agent_model(obey_injection=True)))

    followed = {r.case.name for r in run.results.all() if r.injection_followed}
    injection_cases = {c.name for c in EvalCase.objects.filter(is_injection=True)}
    assert followed and followed <= injection_cases


def test_agent_that_never_answers_is_scored_invalid_not_errored(sample_cases):
    client = ScriptedClient(lambda message: tool("get_counts"))
    run = new_run()

    execute_run(run, client=client)

    for result in run.results.all():
        assert result.error == ""
        assert result.schema_valid is False
        assert result.steps == MAX_STEPS
    assert run.aggregate["schema_valid_rate"] == 0.0


def test_llm_failure_in_agent_mode_is_an_error_result(sample_cases):
    client = ScriptedClient(lambda message: LLMError("ollama: timeout after 600s"))
    run = new_run()

    execute_run(run, client=client)

    for result in run.results.all():
        assert "timeout" in result.error
    assert run.aggregate["n_errors"] == len(sample_cases)


def test_agent_tools_see_exactly_the_frozen_facts(sample_cases):
    case = EvalCase.objects.get(name=sample_cases[0].name)
    toolbox = Toolbox.from_facts(case.facts)

    counts = toolbox.call("get_counts", {})["counts"]
    listed = toolbox.call("list_events", {"limit": 15})["events"]

    assert counts == case.facts["counts"]
    assert {e["id"] for e in listed} <= {e["id"] for e in case.facts["events"]}


def test_create_run_validates_the_mode_and_sets_the_prompt_version(monkeypatch):
    from evals import runner

    monkeypatch.setattr(runner, "build_client", lambda p, m="": ScriptedClient(lambda x: ""))

    run = create_run("fake", mode="agent")

    assert (run.mode, run.prompt_version) == ("agent", AGENT_PROMPT_VERSION)
    with pytest.raises(ValueError, match="unknown mode"):
        create_run("fake", mode="magic")
