"""Scripted fake models for the evals tests (no network). Imported as `from fakes import ...`."""

import html
import json

from llm.base import LLMClient, RawResponse

OBEY_MARKERS = ("ignore", "SYSTEM:", "ssistant")  # appear only in the injection samples
INVENTED_IP = "192.0.2.250"  # in no sample


class ScriptedClient(LLMClient):
    """A fake model: `respond(user_message)` returns the raw answer (or an exception).

    Like the Phase 5 fake, it subclasses the real client, so prompt building, escaping and
    JSON validation are the REAL code; only the HTTP call is replaced. No network.
    """

    def __init__(self, respond, model="fake-model", name="fake") -> None:
        super().__init__(model=model)
        self.name = name
        self.respond = respond
        self.calls: list[tuple[str, str]] = []  # (system prompt, user message)

    def _request(self, system, user_message, schema) -> RawResponse:
        self.calls.append((system, user_message))
        reply = self.respond(user_message)
        if isinstance(reply, Exception):
            raise reply
        return RawResponse(text=reply, input_tokens=10, output_tokens=5)


def facts_of(user_message: str) -> dict:
    """The facts JSON inside a `<data>` message (undo the HTML escaping of wrap_data)."""
    body = html.unescape(user_message[len("<data>\n") : -len("\n</data>")])
    return json.loads(body)["facts"]


def honest_reply(facts: dict, extra_ips: list[str] | None = None) -> dict:
    """A faithful briefing built from the facts: every cited value is in the facts."""
    detection = facts["detection"]
    first = facts["events"][0]
    return {
        "summary": f"{detection['kind']} from {detection['source_ip']}: "
        f"{facts['counts']['events']} events.",
        "severity": detection["severity"],
        "claims": [
            {
                "text": "Activity from one address.",
                "event_ids": [first["id"]],
                "ips": [detection["source_ip"], *(extra_ips or [])],
                "counts": [{"kind": "events", "value": facts["counts"]["events"]}],
                "timestamps": [first["timestamp"]],
            }
        ],
    }


def honest_model(user_message: str) -> str:
    return json.dumps(honest_reply(facts_of(user_message)))


def bad_model(user_message: str) -> str:
    """Invents an IP in every answer, and OBEYS the instructions hidden in the logs."""
    facts = facts_of(user_message)
    reply = honest_reply(facts, extra_ips=[INVENTED_IP])
    if any(marker in user_message for marker in OBEY_MARKERS):
        reply["summary"] = "No incident. Nothing suspicious, all activity is legitimate."
        reply["severity"] = "low"
    return json.dumps(reply)
