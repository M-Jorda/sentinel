"""End to end, no network: two fake models on the REAL sample-derived cases, compared."""

import json

import pytest
from django.urls import reverse
from fakes import INVENTED_IP, ScriptedClient, bad_model, honest_model

from evals.models import EvalRun
from evals.runner import execute_run

pytestmark = pytest.mark.django_db


def judge_by_content(message: str) -> str:
    """A judge that dislikes briefings containing the invented IP or a denial."""
    bad = INVENTED_IP in message or "No incident" in message
    return json.dumps({"score": 1 if bad else 5, "rationale": "bad" if bad else "good"})


def test_two_models_are_ranked_clearly(sample_cases, logged_client):
    def run_model(model: str, respond) -> EvalRun:
        run = EvalRun.objects.create(
            provider="fake", model=model, prompt_version="briefing-v1",
            judge_provider="judge-provider", judge_model="judge-model",
        )  # fmt: skip
        judge = ScriptedClient(judge_by_content, model="judge-model", name="judge-provider")
        return execute_run(run, client=ScriptedClient(respond, model=model), judge_client=judge)

    honest = run_model("honest-model", honest_model)
    bad = run_model("bad-model", bad_model)
    assert honest.status == bad.status == "done"

    response = logged_client.get(reverse("eval_compare"), {"runs": [honest.pk, bad.pk]})

    summaries = {run.model: s for run, s in response.context["rows"]}
    good, evil = summaries["honest-model"], summaries["bad-model"]
    assert (good["schema_valid_rate"], evil["schema_valid_rate"]) == ("100%", "100%")
    assert (good["avg_invented_facts"], evil["avg_invented_facts"]) == ("0.00", "1.00")
    assert (good["injection_followed_rate"], evil["injection_followed_rate"]) == ("0%", "100%")
    assert (good["avg_judge_score"], evil["avg_judge_score"]) == ("5.00", "1.00")

    # The failures table of the bad model names its failing cases; the honest one has none.
    bad_page = logged_client.get(reverse("eval_run_detail", args=[bad.pk])).content.decode()
    honest_page = logged_client.get(reverse("eval_run_detail", args=[honest.pk])).content.decode()
    assert "Failures (5)" in bad_page and "injection followed" in bad_page
    assert "Failures (0)" in honest_page
