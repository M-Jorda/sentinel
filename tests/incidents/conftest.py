"""Fixtures for the incidents tests (the shared ones live in tests/conftest.py)."""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from incidents.briefing_schema import BriefingOutput
from incidents.models import Detection, LogEvent
from llm.base import LLMClient, LLMError, RawResponse

# --- Briefing tests ------------------------------------------------------------------------


class FakeLLMClient(LLMClient):
    """An LLMClient that never touches the network: it replays scripted replies.

    It subclasses the real LLMClient, so `generate()` (prompt building, escaping, JSON
    validation) is the REAL code; only `_request` is replaced. Each reply is a string (the
    model's raw output) or an exception to raise. `calls` records (system, user_message).
    """

    name = "fake"

    def __init__(self, replies: list[str | Exception]) -> None:
        super().__init__(model="fake-model")
        self.replies = list(replies)
        self.calls: list[tuple[str, str]] = []

    def _request(self, system, user_message, schema) -> RawResponse:
        self.calls.append((system, user_message))
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return RawResponse(text=reply, input_tokens=10, output_tokens=5)


@pytest.fixture
def fake_client():
    """Factory: `fake_client([reply1, reply2])`. The last reply repeats if more are needed."""
    return FakeLLMClient


@pytest.fixture
def llm_error():
    return LLMError


BASE_TIME = datetime(2026, 3, 4, 3, 0, 0, tzinfo=UTC)


def _add_event(source, ip, seconds, line, username="root", **extra) -> LogEvent:
    fields = {
        "event_type": "ssh_failed_password",
        "raw_line": f"raw line {line}",
        "line_number": line,
        **extra,
    }
    return LogEvent.objects.create(
        source=source,
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        source_ip=ip,
        username=username,
        **fields,
    )


@pytest.fixture
def env(make_source):
    """A brute-force detection with 12 failed logins, plus events that must NOT be citable."""
    source = make_source("ssh_auth", "x", name="a.log")
    other_source = make_source("ssh_auth", "x", name="b.log")
    events = [
        _add_event(source, "203.0.113.5", i, i + 1, username=f"user{i % 3}") for i in range(12)
    ]
    detection = Detection.objects.create(
        source=source,
        kind="ssh_brute_force",
        source_ip="203.0.113.5",
        window_start=events[0].timestamp,
        window_end=events[-1].timestamp,
        event_count=len(events),
        severity="medium",
        details={"threshold": 10},
    )
    detection.events.set(events)
    return SimpleNamespace(
        source=source,
        detection=detection,
        events=events,
        ip="203.0.113.5",
        # Same source, same IP, but not a triggering event of the detection.
        extra_event=_add_event(source, "203.0.113.5", 500, 100),
        # Same source, a different IP that really exists in the file.
        other_ip_event=_add_event(source, "198.51.100.9", 600, 101),
        # Another file entirely.
        other_source_event=_add_event(other_source, "203.0.113.5", 0, 1),
    )


@pytest.fixture
def good(env) -> dict:
    """A briefing (as a dict) that passes verification against `env`."""
    first = env.events[0]
    return {
        "summary": "SSH brute force from 203.0.113.5: 12 failed passwords in 11 seconds.",
        "severity": "medium",
        "claims": [
            {
                "text": "12 failed logins came from one address.",
                "event_ids": [first.id],
                "ips": [env.ip],
                "counts": [{"kind": "events", "value": 12}, {"kind": "failed_logins", "value": 12}],
                "timestamps": [first.timestamp.isoformat()],
            }
        ],
    }


def _to_output(data: dict) -> BriefingOutput:
    """Build a BriefingOutput from a dict through the JSON path (strict types need it)."""
    return BriefingOutput.model_validate_json(json.dumps(data))


@pytest.fixture
def to_output():
    """`to_output(dict) -> BriefingOutput`."""
    return _to_output


@pytest.fixture
def add_event():
    """`add_event(source, ip, seconds, line_number, username=..., **fields) -> LogEvent`."""
    return _add_event
