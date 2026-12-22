"""Celery tasks of the incidents app: parse an uploaded file, then run detection on it."""

import logging

from celery import shared_task

from llm.registry import get_client

from .agent.service import run_agent_briefing
from .briefing_pipeline import create_briefing, run_briefing
from .models import Briefing, Detection, LogSource
from .services import detect_source, parse_source

logger = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 1000


@shared_task
def parse_log_source(source_id: int) -> None:
    """Parse one uploaded file. On success, chain `run_detection`; on error, mark `failed`.

    The task receives an ID, not a model instance: task arguments are serialized to JSON
    and sent through Redis, and the database row may have changed by the time the task runs.
    """
    try:
        source = LogSource.objects.get(pk=source_id)
    except LogSource.DoesNotExist:
        logger.warning("parse_log_source: source %s no longer exists", source_id)
        return

    source.status = LogSource.Status.PARSING
    source.error_message = ""
    source.save(update_fields=["status", "error_message"])

    try:
        parse_source(source)
    except Exception as exc:  # noqa: BLE001 - any failure must end as a visible "failed" status
        logger.exception("Parsing source %s failed", source_id)
        # .update() writes straight to the database: the in-memory object may be stale
        # after the transaction rolled back.
        LogSource.objects.filter(pk=source_id).update(
            status=LogSource.Status.FAILED,
            error_message=f"{type(exc).__name__}: {exc}"[:MAX_ERROR_LENGTH],
        )
        return

    # Phase 3 chaining: detection starts once the events are committed.
    run_detection.delay(source_id)


@shared_task
def run_detection(source_id: int) -> int:
    """Run the detection rules on a parsed source. Returns the number of detections."""
    try:
        source = LogSource.objects.get(pk=source_id)
    except LogSource.DoesNotExist:
        logger.warning("run_detection: source %s no longer exists", source_id)
        return 0
    return detect_source(source)


@shared_task
def generate_briefing(
    detection_id: int,
    provider: str | None = None,
    briefing_id: int | None = None,
    mode: str = Briefing.Mode.PIPELINE,
) -> int | None:
    """Write and verify the briefing of one detection. Returns the Briefing id.

    `briefing_id` is given by the web view, which creates the `pending` row first so it can
    redirect to its page at once. Without it, the task creates the row itself.
    `mode` is "pipeline" (one prompt) or "agent" (tool investigation, hand-written loop).
    Every failure ends as a visible `failed` status; the task itself does not crash.
    """
    provider = provider or "ollama"
    try:
        detection = Detection.objects.get(pk=detection_id)
    except Detection.DoesNotExist:
        logger.warning("generate_briefing: detection %s no longer exists", detection_id)
        return None
    if briefing_id is None:
        briefing = create_briefing(detection, provider)
    else:
        briefing = Briefing.objects.get(pk=briefing_id, detection=detection)
        if briefing.status != Briefing.Status.PENDING:
            return briefing.pk  # already processed (task delivered twice): do nothing

    try:
        client = get_client(provider)
        if mode == Briefing.Mode.AGENT:
            run_agent_briefing(briefing, client)
        else:
            run_briefing(briefing, client)
    except Exception as exc:  # noqa: BLE001 - never leave a briefing "pending" forever
        logger.exception("Briefing %s failed", briefing.pk)
        Briefing.objects.filter(pk=briefing.pk).update(
            status=Briefing.Status.FAILED,
            error_message=f"{type(exc).__name__}: {exc}"[:MAX_ERROR_LENGTH],
        )
    return briefing.pk
