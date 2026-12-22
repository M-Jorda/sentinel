"""The investigation loop, written by hand: decide -> (act | check) -> decide -> ... -> end.

One turn = one LLM call. The model answers with a tool call or a final briefing:
* tool call  -> `act` runs the tool and records the result as an observation;
* final      -> `check` runs the SAME `verify_briefing` as the plain pipeline. Nothing the
                agent says is `verified` unless it passes. One retry with the errors fed
                back (like the pipeline), then `rejected`.
Hard limits: `MAX_STEPS` LLM calls, bounded observations, bounded transcript.

The step functions (`decide`, `act`, `check`, `route_*`) are plain functions on an `AgentRun`,
so the hand-written loop below and the LangGraph version (`graph.py`) share all the logic and
differ only by who decides the next step.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum

from llm.base import LLMClient, LLMError
from llm.prompting import wrap_data

from ..briefing_facts import sanitize_text
from ..briefing_schema import BriefingOutput
from ..models import Detection
from ..verification import VerificationError, verify_briefing
from .prompt import build_header, build_instructions, build_user_data, header_from_facts
from .schema import AgentAction, FinalAnswer
from .tools import Toolbox

logger = logging.getLogger(__name__)

MAX_AGENT_EVENTS = 20_000  # bigger detections are refused: the tools load every event
MAX_STEPS = 6  # LLM calls, tool calls and final answers together
MAX_FINAL_ATTEMPTS = 2  # the first final answer + exactly one retry
MAX_OBSERVATION_CHARS = 6000
MAX_TRANSCRIPT_CHARS = 20000  # past this, the model is told to answer now
MAX_ARGS_ECHO_CHARS = 200
MAX_FEEDBACK_OUTPUT_CHARS = 2000
MAX_ERROR_MESSAGE_CHARS = 200
MAX_STORED_OUTPUT_CHARS = 20000


class AgentTooLarge(Exception):
    """The detection has too many events for the in-memory tools."""


class RunStatus(StrEnum):
    """A StrEnum member IS a string: RunStatus.VERIFIED == "verified" (like Briefing.Status)."""

    RUNNING = "running"
    VERIFIED = "verified"
    ANSWERED = "answered"  # a final answer exists, but no verifier was asked (benchmark only)
    REJECTED = "rejected"
    FAILED = "failed"  # infrastructure problem, not a verdict


@dataclass
class StepRecord:
    """Everything stored about one LLM call (for the briefing's audit trail)."""

    number: int
    user_message: str
    raw_output: str
    schema_valid: bool
    latency_ms: int
    input_tokens: int | None
    output_tokens: int | None
    tool_name: str | None = None
    tool_args: dict | None = None
    observation: dict | None = None  # what the tool returned
    verification_errors: list[dict] = field(default_factory=list)


@dataclass
class AgentRun:
    """The mutable state of one investigation."""

    client: LLMClient
    toolbox: Toolbox
    instructions: str
    header: dict
    # Checks a final briefing and returns its errors. None = accept the first final answer
    # as it is (the benchmark scores the raw model: no retry, no verification).
    verify: Callable[[BriefingOutput], list[VerificationError]] | None = None
    status: RunStatus = RunStatus.RUNNING
    steps: list[StepRecord] = field(default_factory=list)
    observations: list[dict] = field(default_factory=list)  # shown to the model each turn
    action: AgentAction | None = None  # the model's last valid answer, until it is handled
    final_attempts: int = 0
    final_output: dict | None = None
    error_message: str = ""


def _new_run(client: LLMClient, toolbox: Toolbox, header: dict, verify) -> AgentRun:
    return AgentRun(
        client=client,
        toolbox=toolbox,
        instructions=build_instructions(toolbox.describe()),
        header=header,
        verify=verify,
    )


def start_run_from_facts(facts: dict, client: LLMClient) -> AgentRun:
    """A run over a frozen facts payload, without verification (benchmark of the raw agent)."""
    return _new_run(client, Toolbox.from_facts(facts), header_from_facts(facts), verify=None)


def totals(run: AgentRun) -> tuple[int, int | None, int | None]:
    """(latency_ms, input_tokens, output_tokens) summed over every LLM call of the run."""

    def total(values: list[int | None]) -> int | None:
        known = [v for v in values if v is not None]
        return sum(known) if known else None

    steps = run.steps
    return (
        sum(s.latency_ms for s in steps),
        total([s.input_tokens for s in steps]),
        total([s.output_tokens for s in steps]),
    )


def start_run(detection: Detection, client: LLMClient) -> AgentRun:
    # event_count is a stored column: checking it costs nothing, unlike loading the events.
    if detection.event_count > MAX_AGENT_EVENTS:
        raise AgentTooLarge(
            f"detection has {detection.event_count} events (limit {MAX_AGENT_EVENTS} for the agent)"
        )
    toolbox = Toolbox.from_detection(detection)
    return _new_run(
        client,
        toolbox,
        build_header(detection, toolbox.rows),
        verify=lambda briefing: verify_briefing(briefing, detection),
    )


def steps_left(run: AgentRun) -> int:
    """LLM calls the model may still make (this one included). A huge transcript forces 1."""
    left = MAX_STEPS - len(run.steps)
    if len(json.dumps(run.observations)) > MAX_TRANSCRIPT_CHARS:
        left = min(left, 1)
    return left


def decide(run: AgentRun) -> None:
    """One LLM call. Sets `run.action` if the answer is valid, else records a problem."""
    run.action = None
    if len(run.steps) >= MAX_STEPS:
        run.status = RunStatus.REJECTED
        run.error_message = "Step budget exhausted without a verified final answer."
        return

    left = steps_left(run)
    user_data = build_user_data(run.header, run.observations, left)
    # Last call: only a final answer is allowed (see FinalAnswer).
    schema = FinalAnswer if left == 1 else AgentAction
    try:
        result = run.client.generate(run.instructions, user_data, schema)
    except LLMError as exc:  # infrastructure failure: not the model's fault, not a verdict
        logger.warning("agent LLM call failed: %s", exc)  # full text in the logs only
        run.status = RunStatus.FAILED
        run.error_message = str(exc)[:MAX_ERROR_MESSAGE_CHARS]
        return

    step = StepRecord(
        number=len(run.steps) + 1,
        user_message=wrap_data(user_data),  # exactly what the client sent
        raw_output=result.raw_text[:MAX_STORED_OUTPUT_CHARS],
        schema_valid=result.schema_valid,
        latency_ms=result.latency_ms,
        input_tokens=result.input_tokens,
        output_tokens=result.output_tokens,
    )
    run.steps.append(step)

    if result.parsed is None:
        problem = {"code": "schema_invalid", "details": (result.error or "")[:500]}
        step.verification_errors = [problem]
        problem["message"] = "your reply was not valid JSON for the schema"
        run.observations.append({"step": step.number, **problem})
        return
    if isinstance(result.parsed, FinalAnswer):  # same shape as a normal final answer
        run.action = AgentAction(action="final", briefing=result.parsed.briefing)
    else:
        run.action = result.parsed
    if run.action.action == "tool":
        step.tool_name = run.action.name
        step.tool_args = run.action.args


def act(run: AgentRun) -> None:
    """Run the tool the model asked for and record its result as an observation."""
    step = run.steps[-1]
    action = run.action
    observation = run.toolbox.call(action.name, action.args)
    if len(json.dumps(observation)) > MAX_OBSERVATION_CHARS:
        observation = {"error": "result too large: ask for fewer items"}
    step.observation = observation
    run.observations.append(
        {
            "step": step.number,
            "called": sanitize_text(action.name, 50),
            "args": json.dumps(action.args or {})[:MAX_ARGS_ECHO_CHARS],
            "result": observation,
        }
    )


def check(run: AgentRun) -> None:
    """Verify the final briefing against the database (the same verifier as the pipeline)."""
    step = run.steps[-1]
    briefing = run.action.briefing
    if run.verify is None:
        run.status = RunStatus.ANSWERED
        run.final_output = briefing.model_dump(mode="json")
        return
    errors = run.verify(briefing)
    step.verification_errors = [e.to_dict() for e in errors]
    if not errors:
        run.status = RunStatus.VERIFIED
        # mode="json" turns datetimes into ISO strings so a JSONField can store them.
        run.final_output = briefing.model_dump(mode="json")
        return

    run.final_attempts += 1
    if run.final_attempts >= MAX_FINAL_ATTEMPTS:
        run.status = RunStatus.REJECTED
        run.error_message = "The final briefing failed verification twice."
        return
    run.observations.append(
        {
            "step": step.number,
            "rejected_briefing": step.raw_output[:MAX_FEEDBACK_OUTPUT_CHARS],
            "verification_errors": step.verification_errors,
        }
    )


def route_after_decide(run: AgentRun) -> str:
    """Name of the next step after `decide`: "act", "check", "decide" (try again) or "end"."""
    if run.status != RunStatus.RUNNING:
        return "end"
    if run.action is None:  # invalid answer: ask again (the budget bounds this)
        return "decide"
    return "act" if run.action.action == "tool" else "check"


def route_after_check(run: AgentRun) -> str:
    return "end" if run.status != RunStatus.RUNNING else "decide"


def drive_loop(run: AgentRun) -> None:
    """The hand-written loop. It always ends: every pass through `decide` uses one step."""
    while run.status == RunStatus.RUNNING:
        decide(run)
        next_step = route_after_decide(run)
        if next_step == "act":
            act(run)
        elif next_step == "check":
            check(run)


def run_agent(detection: Detection, client: LLMClient) -> AgentRun:
    run = start_run(detection, client)
    drive_loop(run)
    return run
