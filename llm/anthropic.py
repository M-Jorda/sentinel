"""Anthropic Messages API, called with httpx (no SDK).

Docs: POST /v1/messages. Auth goes in a header, never in the URL.
"""

from pydantic import BaseModel

from llm.base import LLMClient, LLMError, RawResponse

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2026-10-21"  # current version in the docs; temperature/top_p/top_k are removed
DEFAULT_MODEL = "claude-haiku-5-5"  # small and cheap; override with ANTHROPIC_MODEL
MAX_TOKENS = 4096


class AnthropicClient(LLMClient):
    name = "anthropic"

    def __init__(self, api_key: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self._api_key = api_key

    def _request(self, system: str, user_message: str, schema: type[BaseModel]) -> RawResponse:
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        }
        body = {
            "model": self.model,
            "max_tokens": MAX_TOKENS,
            "system": system,  # already contains the JSON schema instructions
            "messages": [{"role": "user", "content": user_message}],
        }
        data = self._post(API_URL, headers, body)
        # The content is a list of blocks (text, thinking...). Keep only the text ones.
        blocks = data.get("content") or []
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        if not text and data.get("stop_reason") != "end_turn":
            raise LLMError(
                f"anthropic: no text in response (stop_reason={data.get('stop_reason')})"
            )
        usage = data.get("usage", {})
        return RawResponse(text, usage.get("input_tokens"), usage.get("output_tokens"))
