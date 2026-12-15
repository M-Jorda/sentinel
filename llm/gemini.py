"""Google Gemini generateContent REST API, called with httpx (no SDK)."""

from pydantic import BaseModel

from llm.base import LLMClient, RawResponse

API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
DEFAULT_MODEL = "gemini-3.5-flash-lite"  # cheapest stable model in the docs; override with env


class GeminiClient(LLMClient):
    name = "gemini"

    def __init__(self, api_key: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self._api_key = api_key

    def _request(self, system: str, user_message: str, schema: type[BaseModel]) -> RawResponse:
        # The key goes in a header (not in the ?key= URL parameter, which ends up in logs).
        headers = {"x-goog-api-key": self._api_key, "content-type": "application/json"}
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user_message}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": schema.model_json_schema(),
                "temperature": 0,
            },
        }
        data = self._post(f"{API_BASE}/{self.model}:generateContent", headers, body)
        candidates = data.get("candidates") or [{}]
        parts = candidates[0].get("content", {}).get("parts", [])
        text = "".join(p.get("text", "") for p in parts)
        usage = data.get("usageMetadata", {})
        return RawResponse(text, usage.get("promptTokenCount"), usage.get("candidatesTokenCount"))
