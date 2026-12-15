"""Tests for infrastructure Celery tasks."""

from sentinel.tasks import ping


def test_ping_returns_pong():
    # `.apply()` runs the task locally and synchronously: no broker, no worker.
    result = ping.apply()

    assert result.get() == "pong"
