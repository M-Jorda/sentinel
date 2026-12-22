"""Storing an agent run on a Briefing. Skipped until the `mode` / `tool_call` fields exist."""

import json

import pytest

from incidents.agent.service import run_agent_briefing
from incidents.models import Briefing, BriefingAttempt

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.skipif(
        not (hasattr(Briefing, "mode") and hasattr(BriefingAttempt, "tool_call")),
        reason="Briefing.mode and BriefingAttempt.tool_call are not written yet",
    ),
]


@pytest.mark.parametrize("engine", ["loop", "graph"])
def test_a_verified_run_is_stored_with_one_attempt_per_call(engine, env, good, fake_client):
    client = fake_client(
        [
            json.dumps({"action": "tool", "name": "get_counts", "args": {}}),
            json.dumps({"action": "final", "briefing": good}),
        ]
    )
    briefing = Briefing.objects.create(detection=env.detection, provider="fake", prompt_version="x")

    run_agent_briefing(briefing, client, engine=engine)

    briefing.refresh_from_db()
    assert briefing.status == "verified"
    assert briefing.mode == "agent"
    assert briefing.final_output["summary"] == good["summary"]
    first, second = briefing.attempts.all()
    assert first.tool_call["name"] == "get_counts"
    assert first.tool_call["result"]["counts"]["events"] == 12
    assert second.tool_call is None


def test_a_rejected_run_stores_no_final_output(env, good, fake_client):
    bad = {**good, "claims": [{**good["claims"][0], "ips": ["203.0.113.250"]}]}
    client = fake_client([json.dumps({"action": "final", "briefing": bad})])
    briefing = Briefing.objects.create(detection=env.detection, provider="fake", prompt_version="x")

    run_agent_briefing(briefing, client)

    briefing.refresh_from_db()
    assert briefing.status == "rejected"
    assert briefing.final_output is None


def test_unknown_engine_is_refused(env, fake_client):
    briefing = Briefing.objects.create(detection=env.detection, provider="fake", prompt_version="x")

    with pytest.raises(ValueError):
        run_agent_briefing(briefing, fake_client(["{}"]), engine="magic")


# --- Integration: web form, Celery task, command, page -------------------------------------


def _agent_replies(good) -> list[str]:
    return [
        json.dumps({"action": "tool", "name": "get_counts", "args": {}}),
        json.dumps({"action": "final", "briefing": good}),
    ]


def test_form_with_agent_mode_creates_an_agent_briefing(
    logged_client, env, good, fake_client, monkeypatch, celery_eager
):
    from django.urls import reverse

    from incidents import tasks

    client = fake_client(_agent_replies(good))
    monkeypatch.setattr(tasks, "get_client", lambda provider: client)

    response = logged_client.post(
        reverse("briefing_create", args=[env.detection.pk]),
        {"provider": "ollama", "mode": "agent"},
    )

    briefing = Briefing.objects.get()
    assert response.status_code == 302
    assert briefing.mode == "agent"
    assert briefing.status == "verified"
    assert briefing.prompt_version == "agent-v1"


def test_form_without_mode_keeps_the_pipeline(
    logged_client, env, good, fake_client, monkeypatch, celery_eager
):
    from django.urls import reverse

    from incidents import tasks

    client = fake_client([json.dumps(good)])
    monkeypatch.setattr(tasks, "get_client", lambda provider: client)

    logged_client.post(reverse("briefing_create", args=[env.detection.pk]), {"provider": "ollama"})

    assert Briefing.objects.get().mode == "pipeline"


def test_unknown_mode_is_refused(logged_client, env):
    from django.urls import reverse

    logged_client.post(
        reverse("briefing_create", args=[env.detection.pk]),
        {"provider": "ollama", "mode": "root"},
    )

    assert Briefing.objects.count() == 0


@pytest.mark.parametrize("engine", ["loop", "graph"])
def test_make_briefing_agent_command(engine, env, good, fake_client, monkeypatch, capsys):
    from django.core.management import call_command

    from incidents.management.commands import make_briefing

    client = fake_client(_agent_replies(good))
    monkeypatch.setattr(make_briefing, "get_client", lambda provider: client)

    call_command("make_briefing", str(env.detection.pk), "--agent", "--engine", engine)

    out = capsys.readouterr().out
    assert "verified" in out and "tool=get_counts" in out


def test_detail_page_shows_the_tool_trace_escaped(logged_client, env, good, fake_client):
    from django.urls import reverse

    client = fake_client(_agent_replies(good))
    briefing = Briefing.objects.create(detection=env.detection, provider="fake", prompt_version="x")
    run_agent_briefing(briefing, client)
    attempt = briefing.attempts.first()
    attempt.tool_call["result"] = {"note": "<script>alert(1)</script>"}
    attempt.save()

    html = logged_client.get(reverse("briefing_detail", args=[briefing.pk])).content.decode()

    assert "get_counts" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_a_too_large_detection_is_refused_without_calling_the_model(env, fake_client, monkeypatch):
    from incidents.agent import loop

    monkeypatch.setattr(loop, "MAX_AGENT_EVENTS", 5)  # env has 12 events
    client = fake_client(["{}"])
    briefing = Briefing.objects.create(detection=env.detection, provider="fake", prompt_version="x")

    run_agent_briefing(briefing, client)

    briefing.refresh_from_db()
    assert briefing.status == "failed"
    assert "limit" in briefing.error_message
    assert client.calls == []


@pytest.mark.parametrize("engine", ["loop", "graph"])
def test_a_crash_keeps_the_steps_done_and_ends_failed(engine, env, good, fake_client, monkeypatch):
    from incidents.agent import graph, loop

    def boom(run):
        raise RuntimeError("db exploded <secret>")

    monkeypatch.setattr(loop, "act", boom)
    monkeypatch.setattr(graph, "act", boom)  # graph.py imported the name itself
    client = fake_client(_agent_replies(good))
    briefing = Briefing.objects.create(detection=env.detection, provider="fake", prompt_version="x")

    run_agent_briefing(briefing, client, engine=engine)

    briefing.refresh_from_db()
    assert briefing.status == "failed"
    assert briefing.error_message == "agent crashed: RuntimeError"  # no message text stored
    assert briefing.attempts.count() == 1  # the first LLM call is kept
    assert briefing.final_output is None
