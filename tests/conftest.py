"""Fixtures shared by the incidents tests."""

import json
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.core.files.base import ContentFile

from incidents.models import LogSource

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


@pytest.fixture
def celery_eager():
    """Make `.delay()` run the task immediately, in-process (no broker, no worker).

    With `task_eager_propagates`, an exception inside a task is raised in the test.
    """
    from sentinel.celery import app

    old = (app.conf.task_always_eager, app.conf.task_eager_propagates)
    app.conf.task_always_eager = True
    app.conf.task_eager_propagates = True
    yield
    app.conf.task_always_eager, app.conf.task_eager_propagates = old


@pytest.fixture(autouse=True)
def media_root(settings, tmp_path):
    """Uploaded files go to a temporary folder, never to the real media/ directory."""
    settings.MEDIA_ROOT = tmp_path / "media"


@pytest.fixture
def user(db):
    return get_user_model().objects.create_user("analyst", password="not-a-real-password")


@pytest.fixture
def logged_client(client, user):
    client.force_login(user)
    return client


@pytest.fixture
def make_source(db):
    """Factory fixture: `make_source("ssh_auth", "line1\\nline2")` creates a LogSource."""

    def _make(kind: str, content: str | bytes, year: int = 2026, name: str = "test.log"):
        data = content.encode("utf-8") if isinstance(content, str) else content
        return LogSource.objects.create(
            name=name, kind=kind, year=year, file=ContentFile(data, name=name)
        )

    return _make


@pytest.fixture(scope="session")
def scenarios() -> dict:
    """The ground truth written by scripts/generate_logs.py."""
    return json.loads((SAMPLES / "scenarios.json").read_text(encoding="utf-8"))


@pytest.fixture
def sample_text():
    """Factory: read a sample file by relative path, e.g. sample_text("auth.log")."""

    def _read(name: str) -> str:
        return (SAMPLES / name).read_text(encoding="utf-8")

    return _read
