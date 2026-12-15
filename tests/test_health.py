"""Tests for the /health/ endpoint and its dependency checks."""

import pytest
from django.urls import reverse

from sentinel import views

# Port 1 on localhost: nothing listens there, the connection is refused immediately.
UNREACHABLE_HOST = "127.0.0.1:1"


@pytest.fixture
def ollama_down(monkeypatch):
    monkeypatch.setattr(views, "check_ollama", lambda: False)


@pytest.mark.django_db
def test_health_ok_when_required_services_are_up(client, monkeypatch, ollama_down):
    monkeypatch.setattr(views, "check_redis", lambda: True)

    response = client.get(reverse("health"))

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "checks": {"database": True, "redis": True, "ollama": False},
    }


@pytest.mark.django_db
def test_health_503_when_redis_is_down(client, monkeypatch, ollama_down):
    monkeypatch.setattr(views, "check_redis", lambda: False)

    response = client.get(reverse("health"))

    assert response.status_code == 503
    assert response.json()["status"] == "degraded"


def test_health_503_when_database_is_down(client, monkeypatch, ollama_down):
    monkeypatch.setattr(views, "check_database", lambda: False)
    monkeypatch.setattr(views, "check_redis", lambda: True)

    response = client.get(reverse("health"))

    assert response.status_code == 503


def test_health_rejects_post(client):
    response = client.post(reverse("health"))

    assert response.status_code == 405


@pytest.mark.django_db
def test_check_database_succeeds_on_test_db():
    assert views.check_database() is True


def test_check_redis_false_when_unreachable(settings):
    settings.REDIS_URL = f"redis://{UNREACHABLE_HOST}/0"

    assert views.check_redis() is False


def test_check_ollama_false_when_unreachable(settings):
    settings.OLLAMA_BASE_URL = f"http://{UNREACHABLE_HOST}"

    assert views.check_ollama() is False
