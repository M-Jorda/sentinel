"""Which providers are available, based on Django settings (i.e. environment variables)."""

from django.conf import settings

from llm import anthropic, gemini
from llm.base import LLMClient
from llm.ollama import OllamaClient

PROVIDERS = ("ollama", "anthropic", "gemini")


def get_client(provider: str) -> LLMClient:
    """Build the client for one provider. Raise ValueError if unknown or not configured."""
    timeout = settings.LLM_TIMEOUT_SECONDS
    if provider == "ollama":
        return OllamaClient(
            base_url=settings.OLLAMA_BASE_URL, model=settings.OLLAMA_MODEL, timeout=timeout
        )
    if provider == "anthropic" and settings.ANTHROPIC_API_KEY:
        return anthropic.AnthropicClient(
            api_key=settings.ANTHROPIC_API_KEY, model=settings.ANTHROPIC_MODEL, timeout=timeout
        )
    if provider == "gemini" and settings.GEMINI_API_KEY:
        return gemini.GeminiClient(
            api_key=settings.GEMINI_API_KEY, model=settings.GEMINI_MODEL, timeout=timeout
        )
    raise ValueError(f"Unknown or disabled provider: {provider!r}")


def get_enabled_clients() -> list[LLMClient]:
    """Ollama always; cloud providers only when their API key is non-empty."""
    clients = []
    for provider in PROVIDERS:
        try:
            clients.append(get_client(provider))
        except ValueError:
            continue  # disabled: no key
    return clients
