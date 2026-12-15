"""Cloud providers are enabled only when their API key is set."""

from llm.registry import get_enabled_clients


def names() -> list[str]:
    return [c.name for c in get_enabled_clients()]


def test_only_ollama_without_keys(settings):
    settings.ANTHROPIC_API_KEY = ""
    settings.GEMINI_API_KEY = ""
    assert names() == ["ollama"]


def test_anthropic_enabled_with_key(settings):
    settings.ANTHROPIC_API_KEY = "k"
    settings.GEMINI_API_KEY = ""
    assert names() == ["ollama", "anthropic"]


def test_all_enabled_with_both_keys(settings):
    settings.ANTHROPIC_API_KEY = "k"
    settings.GEMINI_API_KEY = "k"
    assert names() == ["ollama", "anthropic", "gemini"]


def test_models_and_timeout_come_from_settings(settings):
    settings.GEMINI_API_KEY = "k"
    settings.GEMINI_MODEL = "my-gemini"
    settings.LLM_TIMEOUT_SECONDS = 7.0
    gemini = get_enabled_clients()[-1]
    assert (gemini.model, gemini.timeout) == ("my-gemini", 7.0)


def test_default_timeout_is_long_enough_for_cpu_inference(monkeypatch):
    """Regression (real run): a 120 s timeout killed 2 of 3 briefings on llama3.2:3b/CPU."""
    import runpy
    from pathlib import Path

    from llm.base import DEFAULT_TIMEOUT_SECONDS

    monkeypatch.delenv("LLM_TIMEOUT_SECONDS", raising=False)
    monkeypatch.setenv("DJANGO_SECRET_KEY", "test-only")
    # Evaluate the settings file with the variable unset: this is what a fresh install gets.
    settings_path = Path(__file__).resolve().parents[2] / "sentinel" / "settings.py"
    default = runpy.run_path(str(settings_path))["LLM_TIMEOUT_SECONDS"]
    assert default >= 300
    assert DEFAULT_TIMEOUT_SECONDS >= 300
