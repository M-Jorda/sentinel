"""Security-related settings: safe defaults, HTTPS hardening driven by the environment."""

import runpy
from pathlib import Path

import pytest

SETTINGS_PATH = Path(__file__).resolve().parents[1] / "sentinel" / "settings.py"


def load_settings(monkeypatch, **env) -> dict:
    """Evaluate settings.py with a controlled environment (does not touch django.conf)."""
    for name in ("DJANGO_DEBUG", "DJANGO_HTTPS", "DJANGO_HSTS_SECONDS", "DJANGO_ALLOWED_HOSTS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DJANGO_SECRET_KEY", "test-only")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return runpy.run_path(str(SETTINGS_PATH))


def test_debug_is_off_by_default(monkeypatch):
    assert load_settings(monkeypatch)["DEBUG"] is False


def test_http_dev_defaults_do_not_force_https(monkeypatch):
    cfg = load_settings(monkeypatch)
    assert cfg["SESSION_COOKIE_SECURE"] is False
    assert cfg["SECURE_SSL_REDIRECT"] is False
    assert cfg["SECURE_HSTS_SECONDS"] == 0


def test_https_switch_hardens_cookies_redirect_and_hsts(monkeypatch):
    cfg = load_settings(monkeypatch, DJANGO_HTTPS="true", DJANGO_HSTS_SECONDS="86400")
    assert cfg["SESSION_COOKIE_SECURE"] is True
    assert cfg["CSRF_COOKIE_SECURE"] is True
    assert cfg["SECURE_SSL_REDIRECT"] is True
    assert cfg["SECURE_HSTS_SECONDS"] == 86400
    assert cfg["SECURE_PROXY_SSL_HEADER"] == ("HTTP_X_FORWARDED_PROTO", "https")


@pytest.mark.parametrize("https", ["true", "false"])
def test_session_cookie_is_always_httponly_and_samesite(monkeypatch, https):
    cfg = load_settings(monkeypatch, DJANGO_HTTPS=https)
    assert cfg["SESSION_COOKIE_HTTPONLY"] is True
    assert cfg["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert cfg["CSRF_COOKIE_SAMESITE"] == "Lax"
