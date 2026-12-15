"""Briefing pipeline: generate -> parse -> verify -> (one retry) -> verified | rejected | failed.

The only way a briefing becomes `verified` is `verify_briefing` returning no error. Whatever
the model says (or an attacker made it say), unverified claims are never stored as the
final output.
"""

import logging

from llm.base import LLMClient, LLMError
from llm.prompting import build_system_prompt, wrap_data

from .briefing_facts import build_facts
from .briefing_prompt import BRIEFING_INSTRUCTIONS, PROMPT_VERSION, build_user_data
from .briefing_schema import BriefingOutput
from .models import Briefing, BriefingAttempt, Detection
from .verification import VerificationError, verify_briefing

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 2  # the first try + exactly one retry
MAX_FEEDBACK_OUTPUT_CHARS = 2000  # how much of the previous answer is shown to the model
MAX_ERROR_MESSAGE_CHARS = 1000


def create_briefing(detection: Detection, provider: str) -> Briefing:
    """Create the `pending` row (the UI shows it while the Celery task works)."""
    return Briefing.objects.create(
        detection=detection, provider=provider, prompt_version=PROMPT_VERSION
    )


def run_briefing(briefing: Briefing, client: LLMClient) -> Briefing:
    """Fill a pending briefing: at most `MAX_ATTEMPTS` LLM calls, everything stored."""
    detection = Detection.objects.get(pk=briefing.detection_id)
    facts = build_facts(detection)
    system_prompt = build_system_prompt(BRIEFING_INSTRUCTIONS, BriefingOutput)  # as the client does

    briefing.model = client.model
    briefing.prompt_version = PROMPT_VERSION
    feedback: dict | None = None

    for number in range(1, MAX_ATTEMPTS + 1):
        user_data = build_user_data(facts, feedback)
        user_message = wrap_data(user_data)  # exactly what the client will send
        if number == 1:
            briefing.prompt = f"{system_prompt}\n\n--- user message ---\n{user_message}"

        try:
            result = client.generate(BRIEFING_INSTRUCTIONS, user_data, BriefingOutput)
        except LLMError as exc:  # infrastructure failure: not the model's fault, not a verdict
            briefing.status = Briefing.Status.FAILED
            briefing.error_message = str(exc)[:MAX_ERROR_MESSAGE_CHARS]
            briefing.save()
            return briefing

        if result.parsed is None:
            errors = [
                VerificationError(
                    "schema_invalid",
                    None,
                    "Output is not valid JSON for the schema.",
                    result.error or "",
                )
            ]
        else:
            errors = verify_briefing(result.parsed, detection)

        BriefingAttempt.objects.create(
            briefing=briefing,
            number=number,
            user_message=user_message,
            raw_output=result.raw_text,
            schema_valid=result.schema_valid,
            verification_errors=[e.to_dict() for e in errors],
            latency_ms=result.latency_ms,
            input_tokens=result.input_tokens,
            output_tokens=result.output_tokens,
        )

        if not errors:
            briefing.status = Briefing.Status.VERIFIED
            # mode="json" turns datetimes into ISO strings so the JSONField can store them.
            briefing.final_output = result.parsed.model_dump(mode="json")
            briefing.save()
            return briefing

        # Feed the errors back as DATA for the retry (never in the system prompt).
        feedback = {
            "previous_output": result.raw_text[:MAX_FEEDBACK_OUTPUT_CHARS],
            "verification_errors": [e.to_dict() for e in errors],
        }

    briefing.status = Briefing.Status.REJECTED
    briefing.save()
    return briefing
