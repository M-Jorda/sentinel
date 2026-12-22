"""Run the agent for a `Briefing` row and store everything (one `BriefingAttempt` per LLM call)."""

import logging

from django.db import transaction

from llm.base import LLMClient
from llm.prompting import build_system_prompt

from ..models import Briefing, BriefingAttempt, Detection
from .graph import drive_graph
from .loop import AgentRun, AgentTooLarge, RunStatus, drive_loop, start_run
from .prompt import AGENT_PROMPT_VERSION
from .schema import AgentAction

logger = logging.getLogger(__name__)

ENGINES = {"loop": drive_loop, "graph": drive_graph}


def run_agent_briefing(briefing: Briefing, client: LLMClient, engine: str = "loop") -> Briefing:
    """Fill a pending briefing with an investigation. `engine` is "loop" or "graph"."""
    if engine not in ENGINES:
        raise ValueError(f"unknown engine {engine!r}: choose one of {sorted(ENGINES)}")
    if briefing.status != Briefing.Status.PENDING:
        raise ValueError(f"briefing {briefing.pk} is {briefing.status}: only pending ones can run")
    detection = Detection.objects.get(pk=briefing.detection_id)
    try:
        run = start_run(detection, client)
    except AgentTooLarge as exc:  # nothing was done: no steps to keep
        briefing.status = Briefing.Status.FAILED
        briefing.error_message = str(exc)
        briefing.mode = Briefing.Mode.AGENT
        briefing.save()
        return briefing
    try:
        ENGINES[engine](run)
    except Exception as exc:  # noqa: BLE001 - keep the steps already done, end as `failed`
        logger.exception("agent run crashed for briefing %s", briefing.pk)
        run.status = RunStatus.FAILED
        run.error_message = f"agent crashed: {type(exc).__name__}"
    _store(briefing, run, client)
    return briefing


def _store(briefing: Briefing, run: AgentRun, client: LLMClient) -> None:
    briefing.mode = Briefing.Mode.AGENT
    briefing.model = client.model
    briefing.prompt_version = AGENT_PROMPT_VERSION
    briefing.status = run.status.value
    briefing.final_output = run.final_output  # None unless verified
    briefing.error_message = run.error_message
    if run.steps:
        system = build_system_prompt(run.instructions, AgentAction)
        briefing.prompt = f"{system}\n\n--- user message ---\n{run.steps[0].user_message}"

    # One transaction: a briefing never shows half of its attempts.
    with transaction.atomic():
        BriefingAttempt.objects.bulk_create(  # one INSERT for all the rows
            BriefingAttempt(
                briefing=briefing,
                number=step.number,
                user_message=step.user_message,
                raw_output=step.raw_output,
                schema_valid=step.schema_valid,
                verification_errors=step.verification_errors,
                latency_ms=step.latency_ms,
                input_tokens=step.input_tokens,
                output_tokens=step.output_tokens,
                tool_call=(
                    {"name": step.tool_name, "args": step.tool_args, "result": step.observation}
                    if step.tool_name
                    else None
                ),
            )
            for step in run.steps
        )
        briefing.save()
