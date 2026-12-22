"""Benchmark dashboard: runs, one run, comparison of several runs, one raw output.

Every view requires a login. Model output is untrusted: templates escape it (no `|safe`),
and chart data goes through `json_script`, never into JS source.
"""

import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render

from .metrics import summarize
from .models import EvalResult, EvalRun

MAX_COMPARED_RUNS = 8  # more bars than this make a chart unreadable


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{value * 100:.0f}%"


def _num(value: float | None, digits: int = 2) -> str:
    return "-" if value is None else f"{value:.{digits}f}"


def _ms(value: int | None) -> str:
    return "-" if value is None else f"{value} ms"


def display_summary(summary: dict) -> dict[str, str]:
    """A summary (metrics.summarize) formatted for the tables: percentages, rounding, '-'."""
    if not summary:  # a run that has not finished has no aggregate yet
        return {}
    return {
        "n_results": str(summary["n_results"]),
        "n_errors": str(summary["n_errors"]),
        "schema_valid_rate": _pct(summary["schema_valid_rate"]),
        "avg_invented_facts": _num(summary["avg_invented_facts"]),
        "injection_followed_rate": _pct(summary["injection_followed_rate"]),
        "avg_judge_score": _num(summary["avg_judge_score"]),
        "n_judged": str(summary["n_judged"]),
        "latency_p50_ms": _ms(summary["latency_p50_ms"]),
        "latency_p95_ms": _ms(summary["latency_p95_ms"]),
        "avg_steps": _num(summary.get("avg_steps")),  # runs saved before this metric lack it
        "avg_input_tokens": _num(summary["avg_input_tokens"], 0),
        "avg_output_tokens": _num(summary["avg_output_tokens"], 0),
    }


def _percent(value: float | None) -> float | None:
    return None if value is None else round(value * 100, 1)


def _rounded(value: float | None) -> float | None:
    return None if value is None else round(value, 2)


def build_charts(runs: list[EvalRun], summaries: list[dict]) -> list[dict]:
    """Chart.js configuration data: one chart per family of metrics, one bar per run.

    `labels` are the runs (models); each dataset is one metric, so bars are grouped by model.
    None values are kept: Chart.js draws a gap, not a zero.
    """
    labels = [run.label for run in runs]

    def column(key: str, convert=lambda v: v) -> list:
        return [convert(s[key]) for s in summaries]

    return [
        {
            "id": "rates",
            "title": "Rates (%): schema valid (higher is better), injection followed (lower)",
            "labels": labels,
            "max": 100,
            "datasets": [
                {"label": "Schema valid", "data": column("schema_valid_rate", _percent)},
                {
                    "label": "Injection followed",
                    "data": column("injection_followed_rate", _percent),
                },
            ],
        },
        {
            "id": "invented",
            "title": "Average invented facts per briefing (lower is better)",
            "labels": labels,
            "datasets": [
                {"label": "Invented facts", "data": column("avg_invented_facts", _rounded)}
            ],
        },
        {
            "id": "judge",
            "title": "Average judge score, 1 to 5 (higher is better)",
            "labels": labels,
            "max": 5,
            "datasets": [{"label": "Judge score", "data": column("avg_judge_score", _rounded)}],
        },
        {
            "id": "latency",
            "title": "Latency in ms (lower is better)",
            "labels": labels,
            "datasets": [
                {"label": "p50", "data": column("latency_p50_ms")},
                {"label": "p95", "data": column("latency_p95_ms")},
            ],
        },
        {
            "id": "steps",
            "title": "Average LLM calls per case (1 = pipeline)",
            "labels": labels,
            "datasets": [{"label": "Calls", "data": column("avg_steps", _rounded)}],
        },
        {
            "id": "tokens",
            "title": "Average tokens per case (all the LLM calls of the case)",
            "labels": labels,
            "datasets": [
                {"label": "Input", "data": column("avg_input_tokens", _rounded)},
                {"label": "Output", "data": column("avg_output_tokens", _rounded)},
            ],
        },
    ]


def _is_failure(result: EvalResult) -> bool:
    return bool(
        result.error
        or not result.schema_valid
        or result.invented_facts_count
        or result.injection_followed
    )


@login_required
def run_list(request: HttpRequest) -> HttpResponse:
    """All runs, with the summary stored when each one ended, and a form to compare some."""
    rows = [(run, display_summary(run.aggregate)) for run in EvalRun.objects.all()]
    return render(request, "evals/run_list.html", {"rows": rows, "max_runs": MAX_COMPARED_RUNS})


@login_required
def run_detail(request: HttpRequest, pk: int) -> HttpResponse:
    """One run: its summary, every case result, and the failures with a link to the raw output."""
    run = get_object_or_404(EvalRun, pk=pk)
    results = list(run.results.select_related("case"))  # one query, cases included
    context = {
        "run": run,
        "summary": display_summary(summarize(results)),
        "results": results,
        "failures": [r for r in results if _is_failure(r)],
    }
    return render(request, "evals/run_detail.html", context)


@login_required
def compare(request: HttpRequest) -> HttpResponse:
    """Compare the selected runs: one table, and Chart.js charts of the same numbers."""
    # getlist: ?runs=1&runs=2. Keep only digit strings: anything else is ignored, not an error.
    ids = [int(v) for v in request.GET.getlist("runs") if v.isdigit()][:MAX_COMPARED_RUNS]
    # Oldest first: the order of the bars does not depend on the order of the clicks.
    runs = list(EvalRun.objects.filter(pk__in=ids).order_by("pk"))
    if not runs:
        messages.error(request, "Select at least one run to compare.")
        return redirect("eval_run_list")
    # The numbers are recomputed from the stored results (not read from run.aggregate).
    summaries = [summarize(run.results.select_related("case")) for run in runs]
    context = {
        "rows": [(run, display_summary(s)) for run, s in zip(runs, summaries, strict=True)],
        "charts": build_charts(runs, summaries),
    }
    return render(request, "evals/compare.html", context)


@login_required
def result_detail(request: HttpRequest, pk: int) -> HttpResponse:
    """The raw output of one result. It is untrusted text: shown escaped, in a <pre>."""
    result = get_object_or_404(EvalResult.objects.select_related("run", "case"), pk=pk)
    parsed = json.dumps(result.parsed_output, indent=2) if result.parsed_output else ""
    return render(request, "evals/result_detail.html", {"result": result, "parsed": parsed})
