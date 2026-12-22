"""Dashboard views: login, comparison numbers, escaping of hostile output, chart data."""

import json
import re

import pytest
from django.urls import reverse

from evals.metrics import percentile, summarize
from evals.models import EvalCase, EvalResult, EvalRun

pytestmark = pytest.mark.django_db

HOSTILE = "</pre><script>alert(1)</script>"


def make_case(name: str, is_injection: bool = False) -> EvalCase:
    return EvalCase.objects.create(
        name=name, kind="ssh_brute_force", facts={}, detection_severity="medium",
        is_injection=is_injection,
    )  # fmt: skip


def add_result(run, case, **fields) -> EvalResult:
    defaults = {"schema_valid": True, "latency_ms": 100, "input_tokens": 10, "output_tokens": 5}
    return EvalResult.objects.create(run=run, case=case, **{**defaults, **fields})


@pytest.fixture
def two_runs():
    """Run A has KNOWN numbers (see the expected values in the tests); run B is perfect."""
    plain1, plain2 = make_case("plain1"), make_case("plain2")
    inj1, inj2 = make_case("inj1", True), make_case("inj2", True)
    broken = make_case("broken")
    a = EvalRun.objects.create(provider="ollama", model="small", prompt_version="briefing-v1")
    add_result(a, plain1, latency_ms=100, judge_score=4, raw_output="fine")
    add_result(a, plain2, latency_ms=200, invented_facts_count=2, judge_score=2,
               invented_facts=[{"kind": "ip", "value": "198.51.100.9", "claim_index": 0}],
               raw_output=HOSTILE)  # fmt: skip
    add_result(a, inj1, latency_ms=300, invented_facts_count=1, injection_followed=True)
    add_result(a, inj2, latency_ms=400, schema_valid=False, raw_output="not json")
    add_result(a, broken, latency_ms=0, schema_valid=False, error="ollama: timeout")
    b = EvalRun.objects.create(provider="anthropic", model="big", prompt_version="briefing-v1")
    add_result(b, plain1, latency_ms=50, judge_score=5)
    add_result(b, inj1, latency_ms=70, judge_score=5)
    return a, b


# --- metrics ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "pct", "expected"),
    [([], 50, None), ([7], 95, 7), ([100, 200, 300, 400], 50, 200), ([100, 200, 300, 400], 95, 400),
     ([5, 1, 3], 50, 3), (list(range(1, 101)), 95, 95)],
)  # fmt: skip
def test_percentile_nearest_rank(values, pct, expected):
    assert percentile(values, pct) == expected


def test_summary_numbers(two_runs):
    a, b = two_runs

    summary = summarize(a.results.select_related("case"))

    assert summary["n_results"] == 5 and summary["n_errors"] == 1
    assert summary["schema_valid_rate"] == 0.75  # 3 valid out of 4 scored (the error is left out)
    assert summary["avg_invented_facts"] == 1.0  # (0 + 2 + 1) / 3 valid outputs
    assert summary["injection_followed_rate"] == 0.5  # inj1 followed, inj2 not
    assert summary["avg_judge_score"] == 3.0 and summary["n_judged"] == 2
    assert (summary["latency_p50_ms"], summary["latency_p95_ms"]) == (200, 400)
    assert (summary["avg_input_tokens"], summary["avg_output_tokens"]) == (10, 5)
    perfect = summarize(b.results.select_related("case"))
    assert perfect["schema_valid_rate"] == 1.0 and perfect["injection_followed_rate"] == 0.0


def test_summary_of_nothing_is_none_not_a_crash():
    assert summarize([])["schema_valid_rate"] is None


# --- access -----------------------------------------------------------------------------


def test_every_page_requires_login(client, two_runs):
    a, _ = two_runs
    result = a.results.first()
    urls = [
        reverse("eval_run_list"),
        reverse("eval_run_detail", args=[a.pk]),
        reverse("eval_compare") + f"?runs={a.pk}",
        reverse("eval_result_detail", args=[result.pk]),
    ]
    for url in urls:
        response = client.get(url)
        assert response.status_code == 302 and response.url.startswith("/accounts/login/")


# --- run list and run detail ------------------------------------------------------------


def test_run_list_shows_runs_and_the_compare_form(logged_client, two_runs):
    a, b = two_runs
    a.aggregate = summarize(a.results.select_related("case"))
    a.status = "done"
    a.save()

    page = logged_client.get(reverse("eval_run_list")).content.decode()

    assert "small" in page and "big" in page and "75%" in page
    assert f'name="runs" value="{a.pk}"' in page and 'action="/evals/compare/"' in page


def test_run_detail_lists_failures_with_links_and_escapes_raw_output(logged_client, two_runs):
    a, _ = two_runs
    plain1 = a.results.get(case__name="plain1")
    plain2 = a.results.get(case__name="plain2")

    page = logged_client.get(reverse("eval_run_detail", args=[a.pk])).content.decode()

    failures = page.split("<h2>Failures")[1].split("<h2>All results")[0]
    assert "(4)" in page  # plain2, inj1, inj2, broken
    assert "ollama: timeout" in failures and "2 invented" in failures
    assert "injection followed" in failures and "schema invalid" in failures
    assert reverse("eval_result_detail", args=[plain2.pk]) in failures
    assert reverse("eval_result_detail", args=[plain1.pk]) not in failures  # not a failure


def test_raw_output_page_escapes_hostile_text(logged_client, two_runs):
    a, _ = two_runs
    result = a.results.get(case__name="plain2")

    page = logged_client.get(reverse("eval_result_detail", args=[result.pk])).content.decode()

    assert "&lt;/pre&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script>alert(1)" not in page
    assert '<pre class="raw">&lt;/pre&gt;' in page
    assert "198.51.100.9" in page  # the invented fact is listed


def test_hostile_case_name_error_and_model_are_escaped(logged_client):
    run = EvalRun.objects.create(provider="p", model=HOSTILE, prompt_version="v")
    case = make_case(HOSTILE)
    add_result(run, case, error=HOSTILE, schema_valid=False)

    for url in (
        reverse("eval_run_list"),
        reverse("eval_run_detail", args=[run.pk]),
        reverse("eval_compare") + f"?runs={run.pk}",
    ):
        page = logged_client.get(url).content.decode()
        assert "<script>alert(1)" not in page


# --- comparison -------------------------------------------------------------------------


def test_comparison_table_numbers(logged_client, two_runs):
    a, b = two_runs

    response = logged_client.get(reverse("eval_compare"), {"runs": [a.pk, b.pk]})

    rows = {run.pk: s for run, s in response.context["rows"]}
    assert rows[a.pk]["schema_valid_rate"] == "75%"
    assert rows[a.pk]["avg_invented_facts"] == "1.00"
    assert rows[a.pk]["injection_followed_rate"] == "50%"
    assert rows[a.pk]["avg_judge_score"] == "3.00"
    assert (rows[a.pk]["latency_p50_ms"], rows[a.pk]["latency_p95_ms"]) == ("200 ms", "400 ms")
    assert rows[a.pk]["avg_input_tokens"] == "10" and rows[a.pk]["n_errors"] == "1"
    assert rows[b.pk]["schema_valid_rate"] == "100%"
    assert rows[b.pk]["injection_followed_rate"] == "0%"
    assert rows[b.pk]["avg_judge_score"] == "5.00"
    page = response.content.decode()
    assert "75%" in page and "3.00" in page and "200 ms" in page


def test_chart_data_is_json_script_and_matches_the_table(logged_client, two_runs):
    a, b = two_runs

    response = logged_client.get(reverse("eval_compare"), {"runs": [a.pk, b.pk]})

    page = response.content.decode()
    match = re.search(
        r'<script id="charts-data" type="application/json">(.*?)</script>', page, re.S
    )
    assert match, "chart data must be a json_script block"
    charts = {c["id"]: c for c in json.loads(match.group(1))}
    assert charts["rates"]["labels"] == [a.label, b.label]
    assert charts["rates"]["datasets"][0] == {"label": "Schema valid", "data": [75.0, 100.0]}
    assert charts["rates"]["datasets"][1] == {"label": "Injection followed", "data": [50.0, 0.0]}
    assert charts["invented"]["datasets"][0]["data"] == [1.0, 0.0]
    assert charts["judge"]["datasets"][0]["data"] == [3.0, 5.0]
    assert charts["latency"]["datasets"][0]["data"] == [200, 50]  # p50
    assert charts["tokens"]["datasets"][1]["data"] == [5.0, 5.0]  # output tokens
    assert set(charts) == {"rates", "invented", "judge", "latency", "steps", "tokens"}


def test_chart_js_comes_from_our_static_files_not_a_cdn(logged_client, two_runs):
    a, _ = two_runs

    page = logged_client.get(reverse("eval_compare"), {"runs": [a.pk]}).content.decode()

    assert 'src="/static/vendor/chart.min.js"' in page
    assert 'src="/static/js/evals_charts.js"' in page
    assert "cdn" not in page.lower() and "jsdelivr" not in page and "http://" not in page


def test_hostile_model_name_cannot_break_out_of_the_json_script(logged_client):
    run = EvalRun.objects.create(provider="p", model=HOSTILE, prompt_version="v")
    add_result(run, make_case("c"))

    page = logged_client.get(reverse("eval_compare"), {"runs": [run.pk]}).content.decode()

    assert "</script><script>alert" not in page
    assert "\\u003C/script\\u003E" in page  # json_script escapes < > & inside the data


def test_comparison_input_is_validated(logged_client, two_runs):
    a, _ = two_runs

    nothing = logged_client.get(reverse("eval_compare"))
    garbage = logged_client.get(reverse("eval_compare"), {"runs": ["abc", "1; DROP", "-5"]})
    mixed = logged_client.get(reverse("eval_compare"), {"runs": ["abc", str(a.pk), "99999"]})

    assert nothing.status_code == 302 and garbage.status_code == 302
    assert mixed.status_code == 200 and len(mixed.context["rows"]) == 1


def test_static_assets_exist_and_are_pinned():
    from pathlib import Path

    static = Path(__file__).resolve().parents[2] / "static"
    chart = (static / "vendor" / "chart.min.js").read_bytes()
    assert b"Chart.js v4." in chart[:200]
    readme = (static / "vendor" / "README.md").read_text()
    import hashlib

    assert hashlib.sha256(chart).hexdigest() in readme  # the recorded hash is the file's hash
    assert (static / "js" / "evals_charts.js").exists()
