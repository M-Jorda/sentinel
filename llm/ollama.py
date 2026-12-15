"""Ollama (local models) via its REST API."""

from pydantic import BaseModel

from llm.base import LLMClient, RawResponse


class OllamaClient(LLMClient):
    name = "ollama"

    def __init__(self, base_url: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.base_url = base_url.rstrip("/")

    def _request(self, system: str, user_message: str, schema: type[BaseModel]) -> RawResponse:
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_message},
            ],
            "format": schema.model_json_schema(),  # Ollama constrains the output to this schema
            "stream": False,  # one complete JSON response instead of a stream of chunks
            "options": {"temperature": 0},
        }
        data = self._post(f"{self.base_url}/api/chat", {}, body)
        return RawResponse(
            text=data.get("message", {}).get("content", ""),
            input_tokens=data.get("prompt_eval_count"),
            output_tokens=data.get("eval_count"),
        )
