"""Briefing pipeline: generate -> verify -> one retry -> verified / rejected / failed."""

import json

import pytest

from incidents import tasks
from incidents.briefing_pipeline import MAX_ATTEMPTS, create_briefing, run_briefing
from incidents.briefing_prompt import PROMPT_VERSION
from incidents.models import Briefing

pytestmark = pytest.mark.django_db


def run(env, client) -> Briefing:
    return run_briefing(create_briefing(env.detection, client.name), client)


def bad_ip(good) -> dict:
    return {**good, "claims": [{**good["claims"][0], "ips": ["203.0.113.250"]}]}


def test_first_attempt_ok_is_verified_with_one_attempt(env, good, fake_client):
    client = fake_client([json.dumps(good)])

    briefing = run(env, client)

    assert briefing.status == "verified"
    assert briefing.attempts.count() == 1
    assert len(client.calls) == 1
    assert briefing.final_output["summary"] == good["summary"]
    assert briefing.model == "fake-model"
    assert briefing.prompt_version == PROMPT_VERSION
    # The exact prompt is stored: system part, then the delimited data message.
    assert "--- user message ---\n<data>" in briefing.prompt


def test_invented_ip_then_corrected_on_retry_is_verified_with_two_attempts(env, good, fake_client):
    client = fake_client([json.dumps(bad_ip(good)), json.dumps(good)])

    briefing = run(env, client)

    assert briefing.status == "verified"
    first, second = briefing.attempts.all()
    assert [e["code"] for e in first.verification_errors] == ["ip_not_found"]
    assert second.verification_errors == []
    # The errors were fed back in the 2nd request, as data...
    (system_1, message_1), (system_2, message_2) = client.calls
    assert "ip_not_found" not in message_1
    assert "ip_not_found" in message_2 and "203.0.113.250" in message_2
    assert "previous_attempt" in message_2
    # ...and never in the system prompt, which is identical for both calls.
    assert system_1 == system_2
    assert "203.0.113.250" not in system_2


def test_invented_ip_twice_is_rejected_and_nothing_is_shown_as_final(env, good, fake_client):
    client = fake_client([json.dumps(bad_ip(good))])

    briefing = run(env, client)

    assert briefing.status == "rejected"
    assert briefing.final_output is None
    assert briefing.attempts.count() == 2
    assert all(a.verification_errors for a in briefing.attempts.all())
    assert briefing.attempts.first().raw_output  # kept for the "unverified output" section


def test_schema_invalid_output_counts_as_an_attempt(env, good, fake_client):
    client = fake_client(["this is not json", json.dumps(good)])

    briefing = run(env, client)

    assert briefing.status == "verified"
    first, second = briefing.attempts.all()
    assert first.schema_valid is False
    assert [e["code"] for e in first.verification_errors] == ["schema_invalid"]
    assert second.schema_valid is True
    assert "schema_invalid" in client.calls[1][1]


def test_schema_invalid_twice_is_rejected(env, fake_client):
    briefing = run(env, fake_client(['{"summary": 3}']))

    assert briefing.status == "rejected"
    assert briefing.attempts.count() == 2


def test_llm_error_on_first_call_marks_failed(env, fake_client, llm_error):
    client = fake_client([llm_error("ollama: timeout after 120s")])

    briefing = run(env, client)

    assert briefing.status == "failed"
    assert "timeout" in briefing.error_message
    assert briefing.attempts.count() == 0
    assert briefing.final_output is None


def test_llm_error_on_the_retry_marks_failed_and_keeps_attempt_one(
    env, good, fake_client, llm_error
):
    client = fake_client([json.dumps(bad_ip(good)), llm_error("HTTP 503")])

    briefing = run(env, client)

    assert briefing.status == "failed"
    assert briefing.attempts.count() == 1


def test_never_more_than_two_attempts(env, good, fake_client):
    client = fake_client([json.dumps(bad_ip(good))] * 10)

    briefing = run(env, client)

    assert MAX_ATTEMPTS == 2
    assert len(client.calls) == 2
    assert briefing.attempts.count() == 2


def test_attempt_stores_latency_and_tokens(env, good, fake_client):
    briefing = run(env, fake_client([json.dumps(good)]))

    attempt = briefing.attempts.get()
    assert (attempt.input_tokens, attempt.output_tokens) == (10, 5)
    assert attempt.latency_ms >= 0
    assert attempt.user_message.startswith("<data>")


# --- The Celery task ------------------------------------------------------------------------


def test_task_creates_and_fills_a_briefing(env, good, fake_client, monkeypatch):
    client = fake_client([json.dumps(good)])
    monkeypatch.setattr(tasks, "get_client", lambda provider: client)

    briefing_id = tasks.generate_briefing.apply(args=[env.detection.id, "ollama"]).get()

    assert Briefing.objects.get(pk=briefing_id).status == "verified"


def test_task_marks_failed_instead_of_crashing_on_a_disabled_provider(env, monkeypatch):
    def refuse(provider):
        raise ValueError(f"Unknown or disabled provider: {provider!r}")

    monkeypatch.setattr(tasks, "get_client", refuse)

    briefing_id = tasks.generate_briefing.apply(args=[env.detection.id, "anthropic"]).get()

    briefing = Briefing.objects.get(pk=briefing_id)
    assert briefing.status == "failed"
    assert "disabled provider" in briefing.error_message


def test_task_does_nothing_for_an_already_processed_briefing(env, good, fake_client, monkeypatch):
    client = fake_client([json.dumps(good)])
    monkeypatch.setattr(tasks, "get_client", lambda provider: client)
    briefing = create_briefing(env.detection, "ollama")

    tasks.generate_briefing.apply(args=[env.detection.id, "ollama", briefing.id])
    tasks.generate_briefing.apply(args=[env.detection.id, "ollama", briefing.id])

    assert len(client.calls) == 1  # the second delivery was ignored
