"""Briefing pages: creation, list, detail. LLM text is escaped; rejected claims are not facts."""

import json

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse

from incidents import tasks
from incidents.models import Briefing, BriefingAttempt

pytestmark = pytest.mark.django_db


@pytest.fixture
def patch_llm(monkeypatch, fake_client):
    """`patch_llm([replies])`: the Celery task will use a fake client with these replies."""

    def _patch(replies):
        client = fake_client(replies)
        monkeypatch.setattr(tasks, "get_client", lambda provider: client)
        return client

    return _patch


def test_pages_require_login(client, env):
    briefing = Briefing.objects.create(detection=env.detection, provider="x", prompt_version="v")
    urls = [reverse("briefing_list"), reverse("briefing_detail", args=[briefing.pk])]
    for url in urls:
        assert client.get(url).status_code == 302  # redirected to the login page
    create_url = reverse("briefing_create", args=[env.detection.pk])
    assert client.post(create_url, {"provider": "ollama"}).status_code == 302
    assert Briefing.objects.count() == 1  # the anonymous POST created nothing


def test_create_rejects_get_and_requires_csrf(env):
    user = get_user_model().objects.create_user("csrf-user", password="not-a-real-password")
    strict_client = Client(enforce_csrf_checks=True)  # the default test client skips CSRF
    strict_client.force_login(user)
    url = reverse("briefing_create", args=[env.detection.pk])

    assert strict_client.get(url).status_code == 405
    assert strict_client.post(url, {"provider": "ollama"}).status_code == 403
    assert Briefing.objects.count() == 0


def test_detection_page_offers_the_generate_button(logged_client, env):
    response = logged_client.get(reverse("detection_detail", args=[env.detection.pk]))

    html = response.content.decode()
    assert "Generate briefing" in html
    assert "csrfmiddlewaretoken" in html
    assert '<option value="ollama"' in html


def test_post_creates_a_verified_briefing_and_shows_it(
    logged_client, env, good, patch_llm, celery_eager
):
    patch_llm([json.dumps(good)])

    response = logged_client.post(
        reverse("briefing_create", args=[env.detection.pk]), {"provider": "ollama"}, follow=True
    )

    html = response.content.decode()
    assert response.redirect_chain[0][0].startswith("/briefings/")
    assert "Verified" in html
    assert good["summary"] in html
    assert good["claims"][0]["text"] in html
    assert "Unverified output" not in html  # nothing to distrust when verified


def test_disabled_provider_is_refused(logged_client, env, settings):
    settings.ANTHROPIC_API_KEY = ""

    response = logged_client.post(
        reverse("briefing_create", args=[env.detection.pk]), {"provider": "anthropic"}
    )

    assert response.status_code == 302
    assert Briefing.objects.count() == 0


def test_script_in_llm_output_is_escaped(logged_client, env, good, patch_llm, celery_eager):
    evil = "<script>alert('xss')</script>"
    good["summary"] = f"{evil} brute force"
    good["claims"][0]["text"] = f"<img src=x onerror=alert(1)> {evil}"
    patch_llm([json.dumps(good)])

    response = logged_client.post(
        reverse("briefing_create", args=[env.detection.pk]), {"provider": "ollama"}, follow=True
    )

    html = response.content.decode()
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert" in html
    assert "<img src=x" not in html


def test_rejected_briefing_does_not_present_claims_as_verified(logged_client, env):
    evil_raw = json.dumps(
        {"summary": "UNVERIFIED-SUMMARY <script>alert(1)</script>", "severity": "low", "claims": []}
    )
    briefing = Briefing.objects.create(
        detection=env.detection, provider="fake", prompt_version="v", status="rejected"
    )
    BriefingAttempt.objects.create(
        briefing=briefing, number=1, user_message="<data></data>", raw_output=evil_raw,
        schema_valid=True,
        verification_errors=[
            {"code": "ip_not_found", "claim_index": 0, "message": "No event", "value": "<b>1.2.3.4"}
        ],
    )  # fmt: skip

    html = logged_client.get(reverse("briefing_detail", args=[briefing.pk])).content.decode()

    assert "REJECTED" in html
    assert "ip_not_found" in html
    assert "Every event, IP, count and timestamp cited below was checked" not in html
    assert "<h2>Claims</h2>" not in html
    # The raw output exists only inside the collapsed, labelled section, and is escaped.
    assert html.index("Unverified output") < html.index("UNVERIFIED-SUMMARY")
    assert "<script>alert" not in html
    assert "&lt;b&gt;1.2.3.4" in html
    assert briefing.final_output is None


def test_failed_briefing_shows_the_error(logged_client, env):
    briefing = Briefing.objects.create(
        detection=env.detection, provider="fake", prompt_version="v", status="failed",
        error_message="ollama: timeout after 120s",
    )  # fmt: skip

    html = logged_client.get(reverse("briefing_detail", args=[briefing.pk])).content.decode()

    assert "Failed" in html and "timeout after 120s" in html


def test_pending_briefing_refreshes_itself(logged_client, env):
    briefing = Briefing.objects.create(detection=env.detection, provider="fake", prompt_version="v")

    html = logged_client.get(reverse("briefing_detail", args=[briefing.pk])).content.decode()

    assert 'http-equiv="refresh"' in html


def test_list_shows_briefings_with_their_status(logged_client, env):
    Briefing.objects.create(
        detection=env.detection, provider="fake", prompt_version="v", status="rejected"
    )

    html = logged_client.get(reverse("briefing_list")).content.decode()

    assert "Rejected" in html and "Briefing #" in html


def test_make_briefing_command(env, good, fake_client, monkeypatch, capsys):
    from django.core.management import call_command

    from incidents.management.commands import make_briefing

    client = fake_client([json.dumps(good)])
    monkeypatch.setattr(make_briefing, "get_client", lambda provider: client)

    call_command("make_briefing", str(env.detection.pk), "--provider", "ollama")

    assert "verified" in capsys.readouterr().out
