"""Infrastructure Celery tasks."""

from celery import shared_task


@shared_task
def ping() -> str:
    """Trivial task used to check that a worker picks up and runs jobs."""
    return "pong"
