"""Common interface for all LLM providers.

Each provider only implements `_request` (one HTTP call). Everything else (wrapping the
untrusted data, timing, JSON validation, logging) lives here so it behaves identically
for every provider. This is the "template method" pattern.
"""

import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

import httpx
from pydantic import BaseModel, ValidationError

from llm.prompting import build_system_prompt, wrap_data

# Django-agnostic: the standard library logger, configured by whoever uses the package.
logger = logging.getLogger("llm")

DEFAULT_TIMEOUT_SECONDS = 600.0  # CPU inference of a local model is slow (see settings.py)
LOG_TRUNCATE_CHARS = 300


class LLMError(Exception):
    """Infrastructure failure (timeout, network error, HTTP error status).

    Invalid model output is NOT an error: it is returned in LLMResult (schema_valid=False).
    """


@dataclass
class RawResponse:
    """What a provider returns before we parse it."""

    text: str
    input_tokens: int | None = None
    output_tokens: int | None = None


# A dataclass generates __init__, __repr__ and __eq__ from the annotated fields.
@dataclass
class LLMResult:
    provider: str
    model: str
    raw_text: str
    latency_ms: int
    parsed: BaseModel | None = None  # validated instance, or None if the output was invalid
    schema_valid: bool = False
    error: str | None = None  # validation error message when schema_valid is False
    input_tokens: int | None = None
    output_tokens: int | None = None


def truncate(text: str, limit: int = LOG_TRUNCATE_CHARS) -> str:
    """Shorten text for logs, marking that it was cut."""
    if len(text) <= limit:
        return text
    return f"{text[:limit]}... [truncated, {len(text)} chars]"


class LLMClient(ABC):  # ABC: cannot be instantiated unless all @abstractmethod are implemented
    name: str  # provider name, e.g. "ollama"

    def __init__(
        self,
        model: str,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
    ) -> None:
        self.model = model
        self.timeout = timeout
        # Injecting the httpx client lets tests pass one built on httpx.MockTransport.
        self._http = client if client is not None else httpx.Client()

    @abstractmethod
    def _request(self, system: str, user_message: str, schema: type[BaseModel]) -> RawResponse:
        """Perform the provider-specific HTTP call. Raise LLMError on infrastructure errors."""

    def _post(self, url: str, headers: dict[str, str], body: dict) -> dict:
        """POST JSON and return the decoded response. Any failure becomes an LLMError."""
        try:
            response = self._http.post(url, headers=headers, json=body, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except httpx.TimeoutException as exc:
            raise LLMError(f"{self.name}: timeout after {self.timeout}s") from exc
        except httpx.HTTPStatusError as exc:
            # Only the status code and a short body excerpt: never the request headers (API key).
            status = exc.response.status_code
            raise LLMError(f"{self.name}: HTTP {status}: {truncate(exc.response.text)}") from exc
        except (httpx.HTTPError, ValueError) as exc:  # network error, or body is not JSON
            raise LLMError(f"{self.name}: request failed: {type(exc).__name__}") from exc

    def generate(self, system: str, user_data: str, schema: type[BaseModel]) -> LLMResult:
        """Send instructions (system) and untrusted data (user_data); validate against schema."""
        system_prompt = build_system_prompt(system, schema)
        user_message = wrap_data(user_data)

        start = time.perf_counter()
        raw = self._request(system_prompt, user_message, schema)  # may raise LLMError
        latency_ms = int((time.perf_counter() - start) * 1000)

        parsed: BaseModel | None = None
        error: str | None = None
        try:
            # model_validate_json parses AND validates; invalid JSON also raises ValidationError.
            parsed = schema.model_validate_json(raw.text)
        except ValidationError as exc:
            error = truncate(str(exc), 1000)

        result = LLMResult(
            provider=self.name,
            model=self.model,
            raw_text=raw.text,
            latency_ms=latency_ms,
            parsed=parsed,
            schema_valid=parsed is not None,
            error=error,
            input_tokens=raw.input_tokens,
            output_tokens=raw.output_tokens,
        )
        logger.info(
            "llm call provider=%s model=%s latency_ms=%d input_tokens=%s output_tokens=%s "
            "schema_valid=%s prompt=%r output=%r",
            result.provider,
            result.model,
            result.latency_ms,
            result.input_tokens,
            result.output_tokens,
            result.schema_valid,
            truncate(f"{system_prompt}\n{user_message}"),
            truncate(raw.text),
        )
        return result
