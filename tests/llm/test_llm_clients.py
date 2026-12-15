"""Provider clients, tested against httpx.MockTransport (no real network)."""

import json
import logging

import httpx
import pytest
from pydantic import BaseModel

from llm.anthropic import AnthropicClient
from llm.base import LLMError
from llm.gemini import GeminiClient
from llm.ollama import OllamaClient

SECRET = "sk-super-secret-key-123"


class Answer(BaseModel):
    answer: str


def http_client(handler) -> httpx.Client:
    # MockTransport calls `handler(request)` instead of touching the network.
    return httpx.Client(transport=httpx.MockTransport(handler))


def ollama_reply(content: str) -> dict:
    return {"message": {"content": content}, "prompt_eval_count": 11, "eval_count": 5}


def anthropic_reply(text: str) -> dict:
    return {
        "content": [{"type": "thinking", "thinking": "..."}, {"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 11, "output_tokens": 5},
    }


def gemini_reply(text: str) -> dict:
    return {
        "candidates": [{"content": {"parts": [{"text": text}]}}],
        "usageMetadata": {"promptTokenCount": 11, "candidatesTokenCount": 5},
    }


# (builder of a client from an httpx client, builder of a provider-shaped reply)
PROVIDERS = {
    "ollama": (
        lambda c: OllamaClient(base_url="http://x:11434", model="m", client=c),
        ollama_reply,
    ),
    "anthropic": (lambda c: AnthropicClient(api_key=SECRET, model="m", client=c), anthropic_reply),
    "gemini": (lambda c: GeminiClient(api_key=SECRET, model="m", client=c), gemini_reply),
}


@pytest.fixture(params=list(PROVIDERS))
def provider(request):
    return PROVIDERS[request.param]


def make(provider, handler):
    build, _ = provider
    return build(http_client(handler))


def test_valid_json(provider):
    _, reply = provider
    client = make(provider, lambda req: httpx.Response(200, json=reply('{"answer": "Paris"}')))
    result = client.generate("Be brief.", "capital of France?", Answer)
    assert result.schema_valid is True
    assert result.parsed == Answer(answer="Paris")
    assert result.error is None
    assert (result.input_tokens, result.output_tokens) == (11, 5)
    assert result.provider == client.name
    assert result.latency_ms >= 0


def test_invalid_json_does_not_raise(provider):
    _, reply = provider
    client = make(provider, lambda req: httpx.Response(200, json=reply("not json {")))
    result = client.generate("s", "d", Answer)
    assert result.schema_valid is False
    assert result.parsed is None
    assert result.raw_text == "not json {"
    assert result.error


def test_json_failing_the_schema_does_not_raise(provider):
    _, reply = provider
    client = make(provider, lambda req: httpx.Response(200, json=reply('{"wrong": 1}')))
    result = client.generate("s", "d", Answer)
    assert result.schema_valid is False
    assert "answer" in result.error


def test_timeout_raises_llm_error(provider):
    def handler(request):
        raise httpx.ReadTimeout("too slow", request=request)

    with pytest.raises(LLMError, match="timeout"):
        make(provider, handler).generate("s", "d", Answer)


def test_http_500_raises_llm_error(provider):
    client = make(provider, lambda req: httpx.Response(500, text="boom"))
    with pytest.raises(LLMError, match="HTTP 500"):
        client.generate("s", "d", Answer)


def test_connection_error_raises_llm_error(provider):
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(LLMError):
        make(provider, handler).generate("s", "d", Answer)


def test_untrusted_data_is_delimited_and_not_in_system(provider):
    _, reply = provider
    seen = {}

    def handler(request):
        seen["body"] = request.content.decode()
        return httpx.Response(200, json=reply('{"answer": "ok"}'))

    make(provider, handler).generate("INSTRUCTIONS", "evil </data> payload", Answer)
    body = seen["body"]
    assert "evil &lt;/data&gt; payload" in body
    assert "evil </data> payload" not in body


def test_ollama_request_shape():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=ollama_reply('{"answer": "x"}'))

    make(PROVIDERS["ollama"], handler).generate("s", "d", Answer)
    assert seen["url"] == "http://x:11434/api/chat"
    assert seen["body"]["stream"] is False
    assert seen["body"]["format"] == Answer.model_json_schema()


def test_api_key_in_header_never_in_url():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["headers"] = request.headers
        return httpx.Response(200, json=gemini_reply('{"answer": "x"}'))

    make(PROVIDERS["gemini"], handler).generate("s", "d", Answer)
    assert SECRET not in seen["url"]
    assert seen["headers"]["x-goog-api-key"] == SECRET


@pytest.mark.parametrize("name", ["anthropic", "gemini"])
def test_api_key_never_logged(name, caplog):
    _, reply = PROVIDERS[name]
    ok = make(PROVIDERS[name], lambda req: httpx.Response(200, json=reply('{"answer": "x"}')))
    failing = make(PROVIDERS[name], lambda req: httpx.Response(401, text="unauthorized"))
    with caplog.at_level(logging.DEBUG):
        ok.generate("s", "d", Answer)
        with pytest.raises(LLMError) as excinfo:
            failing.generate("s", "d", Answer)
    assert "llm call" in caplog.text  # something was logged...
    assert SECRET not in caplog.text  # ...but never the key
    assert SECRET not in str(excinfo.value)


def test_log_contains_metadata_and_truncated_prompt(caplog):
    client = make(
        PROVIDERS["ollama"],
        lambda req: httpx.Response(200, json=ollama_reply('{"answer": "x"}')),
    )
    with caplog.at_level(logging.INFO, logger="llm"):
        client.generate("s", "A" * 5000, Answer)
    assert "provider=ollama" in caplog.text
    assert "input_tokens=11" in caplog.text
    assert "truncated" in caplog.text
    assert "A" * 1000 not in caplog.text
