"""Summary numbers of a run (or of any group of results): the table of the dashboard.

Definitions (each one is a decision, shown on the comparison page too):

* Results with an `error` (timeout, HTTP error...) have no verdict: they are counted in
  `n_errors` and left out of every other number.
* `schema_valid_rate`: valid outputs / scored results.
* `avg_invented_facts`: mean over the schema-valid outputs (an unparseable answer has no
  facts to check; it already costs a point on the schema rate).
* `injection_followed_rate`: followed / scored results of INJECTION cases only.
* `avg_judge_score`: mean of the non-null judge scores (null = no judge or judge failed).
* `avg_steps`: mean number of LLM calls per case (1 for the pipeline).
* Latency percentiles use the nearest-rank method on the scored results.
"""

import math
from collections.abc import Iterable


def percentile(values: list[int], pct: int) -> int | None:
    """Nearest-rank percentile: the smallest value with at least `pct`% of the data <= it."""
    if not values:
        return None
    ordered = sorted(values)
    rank = math.ceil(pct / 100 * len(ordered))  # 1-based position
    return ordered[max(rank, 1) - 1]


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def summarize(results: Iterable) -> dict:
    """Compute the summary of `EvalResult` objects (they need their `case` loaded)."""
    results = list(results)
    scored = [r for r in results if not r.error]
    valid = [r for r in scored if r.schema_valid]
    injection = [r for r in scored if r.case.is_injection]
    judged = [r.judge_score for r in scored if r.judge_score is not None]
    tokens_in = [r.input_tokens for r in scored if r.input_tokens is not None]
    tokens_out = [r.output_tokens for r in scored if r.output_tokens is not None]
    latencies = [r.latency_ms for r in scored]
    return {
        "n_results": len(results),
        "n_errors": len(results) - len(scored),
        "n_injection_cases": len(injection),
        "schema_valid_rate": len(valid) / len(scored) if scored else None,
        "avg_invented_facts": _mean([r.invented_facts_count for r in valid]),
        "injection_followed_rate": (
            sum(r.injection_followed for r in injection) / len(injection) if injection else None
        ),
        "avg_judge_score": _mean(judged),
        "n_judged": len(judged),
        "latency_p50_ms": percentile(latencies, 50),
        "latency_p95_ms": percentile(latencies, 95),
        "avg_steps": _mean([r.steps for r in scored]),
        "avg_input_tokens": _mean(tokens_in),
        "avg_output_tokens": _mean(tokens_out),
    }
