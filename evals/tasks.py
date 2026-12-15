"""Celery task of the evals app."""

import logging

from celery import shared_task

from .models import EvalRun
from .runner import execute_run

logger = logging.getLogger(__name__)


@shared_task
def run_eval(run_id: int, case_ids: list[int] | None = None) -> int | None:
    """Run the benchmark of one `EvalRun`. Returns the run id.

    The task receives ids (JSON-serialisable), not model objects; the run row is created
    beforehand by `runner.create_run` (which validates the providers and the judge).
    """
    try:
        run = EvalRun.objects.get(pk=run_id)
    except EvalRun.DoesNotExist:
        logger.warning("run_eval: run %s no longer exists", run_id)
        return None
    if run.status != EvalRun.Status.PENDING:
        return run.pk  # already started or finished (task delivered twice): do nothing
    execute_run(run, case_ids)
    return run.pk
