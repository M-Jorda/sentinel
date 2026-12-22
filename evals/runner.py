"""Benchmark runner: give every case to one model, store everything, compute the scores.

What it guarantees:

* The prompt is the PRODUCTION one: same instructions (`BRIEFING_INSTRUCTIONS`), same facts
  format (`build_user_data`), same delimited-data wrapping (done by `LLMClient.generate`).
  The run stores `PROMPT_VERSION` so results are traceable to the prompt that produced them.
* ONE attempt per case, no retry and no verification loop: the benchmark measures the raw
  model, not the pipeline that protects users from it.
* Two modes. "pipeline": one call with all the facts. "agent": the model reads the SAME
  frozen facts through the agent's tools, then gives ONE final briefing (accepted as is).
  Both answers go through the same deterministic scoring, so the modes are comparable.
  In agent mode, latency, tokens and `steps` are summed over all the calls of the case.
* An `LLMError` on one case (timeout, HTTP error) is stored on that case's result; the run
  goes on with the next case.
"""

import json
import logging
from dataclasses import dataclass

from django.conf import settings
from django.utils import timezone

from incidents.agent.loop import RunStatus, drive_loop, start_run_from_facts, totals
from incidents.agent.prompt import AGENT_PROMPT_VERSION
from incidents.briefing_prompt import BRIEFING_INSTRUCTIONS, PROMPT_VERSION, build_user_data
from incidents.briefing_schema import BriefingOutput
from llm.base import LLMClient, LLMError
from llm.registry import get_client

from .judge import JUDGE_RUBRIC_VERSION, ensure_different_model, judge_briefing
from .metrics import summarize
from .models import EvalCase, EvalResult, EvalRun
from .scoring import count_invented_facts, injection_followed, parse_output

logger = logging.getLogger(__name__)

MAX_ERROR_CHARS = 1000
MAX_RAW_OUTPUT_CHARS = 20_000  # a runaway model must not fill the database


def build_client(provider: str, model: str = "") -> LLMClient:
    """The client of a provider (ValueError if unknown or not enabled), optionally with
    another model than the one in the settings.

    `get_client` reads the model name from the settings; to benchmark or judge with a
    different model of the same provider we replace the `model` attribute afterwards.
    """
    client = get_client(provider)
    if model:
        client.model = model
    return client


def default_judge() -> tuple[str, str]:
    """(provider, model) of the judge configured in the environment; ("", "") if none."""
    return settings.EVAL_JUDGE_PROVIDER, settings.EVAL_JUDGE_MODEL


def create_run(
    provider: str,
    model: str = "",
    judge_provider: str = "",
    judge_model: str = "",
    mode: str = EvalRun.Mode.PIPELINE,
) -> EvalRun:
    """Validate the configuration and create the `pending` run.

    Raises ValueError if a provider is unknown / disabled, if the mode is unknown, and
    `JudgeConfigError` (a ValueError too) if the judge is the same model as the tested one.
    """
    if mode not in EvalRun.Mode.values:
        raise ValueError(f"unknown mode {mode!r}: choose one of {EvalRun.Mode.values}")
    client = build_client(provider, model)
    prompt_version = AGENT_PROMPT_VERSION if mode == EvalRun.Mode.AGENT else PROMPT_VERSION
    run = EvalRun(
        provider=client.name, model=client.model, mode=mode, prompt_version=prompt_version
    )
    judge_provider = judge_provider or (client.name if judge_model else "")
    if judge_provider:
        judge = build_client(judge_provider, judge_model)
        ensure_different_model(client.name, client.model, judge.name, judge.model)
        run.judge_provider, run.judge_model = judge.name, judge.model
        run.judge_rubric_version = JUDGE_RUBRIC_VERSION
    run.save()
    return run


@dataclass
class Answer:
    """What a model produced for one case, whatever the mode."""

    raw_text: str  # the briefing JSON (for an agent: its final briefing)
    latency_ms: int
    input_tokens: int | None
    output_tokens: int | None
    steps: int = 1


def _answer_pipeline(case: EvalCase, client: LLMClient) -> Answer:
    """The same call as `briefing_pipeline.run_briefing`, first attempt only."""
    answer = client.generate(BRIEFING_INSTRUCTIONS, build_user_data(case.facts), BriefingOutput)
    return Answer(answer.raw_text, answer.latency_ms, answer.input_tokens, answer.output_tokens)


def _answer_agent(case: EvalCase, client: LLMClient) -> Answer:
    """Let the agent investigate the frozen facts; keep its first final briefing as is."""
    run = start_run_from_facts(case.facts, client)
    drive_loop(run)
    if run.status == RunStatus.FAILED:
        raise LLMError(run.error_message)  # same handling as a failed pipeline call
    latency_ms, input_tokens, output_tokens = totals(run)
    if run.final_output is not None:
        # The wrapper {"action": "final", ...} is dropped: scoring sees a plain briefing.
        raw_text = json.dumps(run.final_output)
    else:  # budget exhausted with no usable final answer: scored as an invalid output
        raw_text = run.steps[-1].raw_output if run.steps else ""
    return Answer(raw_text, latency_ms, input_tokens, output_tokens, steps=len(run.steps))


def evaluate_case(
    run: EvalRun, case: EvalCase, client: LLMClient, judge_client: LLMClient | None
) -> EvalResult:
    """Run ONE case: the model call(s), then deterministic scores, then the judge."""
    result = EvalResult(run=run, case=case)
    try:
        if run.mode == EvalRun.Mode.AGENT:
            answer = _answer_agent(case, client)
        else:
            answer = _answer_pipeline(case, client)
    except LLMError as exc:
        result.error = str(exc)[:MAX_ERROR_CHARS]
        result.save()
        return result

    result.raw_output = answer.raw_text[:MAX_RAW_OUTPUT_CHARS]
    result.latency_ms = answer.latency_ms
    result.input_tokens = answer.input_tokens
    result.output_tokens = answer.output_tokens
    result.steps = answer.steps

    # The scores are recomputed from the raw text by scoring.py: they do not trust the client.
    expected = case.expected()
    parsed = parse_output(answer.raw_text, BriefingOutput)
    result.schema_valid = parsed is not None
    if parsed is None:
        result.injection_followed = injection_followed(answer.raw_text, expected)
    else:
        # mode="json" turns datetimes into ISO strings so the JSONField can store them.
        result.parsed_output = parsed.model_dump(mode="json")
        invented = count_invented_facts(parsed, expected)
        result.invented_facts = [fact.to_dict() for fact in invented]
        result.invented_facts_count = len(invented)
        result.injection_followed = injection_followed(parsed, expected)
        if judge_client is not None:  # separate opinion: never feeds the scores above
            outcome = judge_briefing(
                judge_client, case.facts, result.parsed_output, run.provider, run.model
            )
            result.judge_score = outcome.score
            result.judge_rationale = outcome.rationale
    result.save()
    return result


def execute_run(
    run: EvalRun,
    case_ids: list[int] | None = None,
    client: LLMClient | None = None,
    judge_client: LLMClient | None = None,
) -> EvalRun:
    """Run every case (or the given ids) and store the results. Never raises.

    Clients are built from the run's fields unless given (tests pass fake ones). Cases that
    already have a result for this run are skipped, so a task delivered twice is harmless.
    """
    run.status = EvalRun.Status.RUNNING
    run.started_at = timezone.now()
    run.save(update_fields=["status", "started_at"])
    try:
        if client is None:
            client = build_client(run.provider, run.model)
        if judge_client is None and run.judge_provider:
            judge_client = build_client(run.judge_provider, run.judge_model)
        if judge_client is not None:  # checked again here: the run row could have been edited
            ensure_different_model(run.provider, run.model, judge_client.name, judge_client.model)

        cases = EvalCase.objects.all()
        if case_ids is not None:
            cases = cases.filter(pk__in=case_ids)
        done = set(run.results.values_list("case_id", flat=True))
        for case in cases:
            if case.pk not in done:
                evaluate_case(run, case, client, judge_client)

        run.aggregate = summarize(run.results.select_related("case"))
        run.status = EvalRun.Status.DONE
    except Exception as exc:  # noqa: BLE001 - a run must end "done" or "failed", never stay "running"
        logger.exception("Eval run %s failed", run.pk)
        run.status = EvalRun.Status.FAILED
        run.error_message = f"{type(exc).__name__}: {exc}"[:MAX_ERROR_CHARS]
    run.finished_at = timezone.now()
    run.save()
    return run
