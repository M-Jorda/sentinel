"""Facts builder: what the LLM is allowed to know about a detection.

Everything comes from the database (never from the raw uploaded file). Event fields that an
attacker controls (username, path, user agent) are sanitised and length-capped here; then
`llm.prompting.wrap_data` HTML-escapes the whole JSON, so the text cannot close the
`<data>` block either. Two layers, on purpose.
"""

import json
import unicodedata
from datetime import UTC, datetime

from .models import Detection
from .verification import COUNT_KINDS, compute_counts, detection_event_rows

MAX_FACT_EVENTS = 50  # events listed in the facts (the counts still cover all of them)
MAX_USERNAME_CHARS = 80
MAX_PATH_CHARS = 200
MAX_USER_AGENT_CHARS = 200
MAX_DETAIL_CHARS = 80


def sanitize_text(value: str, limit: int) -> str:
    """Remove control characters and cap the length.

    unicodedata.category() returns a code like "Lu" (letter) or "Cc" (control character).
    All "C*" categories are control / format / invisible characters (newlines, NUL, bidi
    overrides, zero-width spaces...): they are used to hide or forge text, so we drop them.
    """
    cleaned = "".join(ch for ch in value if not unicodedata.category(ch).startswith("C"))
    if len(cleaned) > limit:
        return cleaned[:limit] + "..."
    return cleaned


def _clean_details(value):
    """Sanitise recursively the strings of `Detection.details` (it can hold usernames)."""
    if isinstance(value, str):
        return sanitize_text(value, MAX_DETAIL_CHARS)
    if isinstance(value, dict):
        return {
            sanitize_text(str(k), MAX_DETAIL_CHARS): _clean_details(v) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_clean_details(item) for item in value[:MAX_FACT_EVENTS]]
    return value  # numbers, booleans, None


def format_timestamp(value: datetime) -> str:
    """ISO 8601 in UTC with an explicit offset: the form the model must copy back."""
    return value.astimezone(UTC).isoformat()


def redact_query(path: str) -> str:
    """Keep the parameter names of a query string, hide their values.

    `/x?token=SECRET&id=1` becomes `/x?token=[redacted]&id=[redacted]`. The names still show
    what a scanner tried; the values (tokens, passwords) never reach an LLM provider or the
    stored prompts.
    """
    base, separator, query = path.partition("?")
    if not separator:
        return path
    params = (param.partition("=") for param in query.split("&"))
    hidden = "&".join(f"{key}=[redacted]" if eq else key for key, eq, _ in params)
    return f"{base}?{hidden}"


def event_fact(row: dict) -> dict:
    """One event row as shown to the model (attacker-controlled fields sanitised and capped)."""
    return {
        "id": row["id"],
        "timestamp": format_timestamp(row["timestamp"]),
        "event_type": row["event_type"],
        "username": sanitize_text(row["username"], MAX_USERNAME_CHARS),
        "path": sanitize_text(redact_query(row["path"]), MAX_PATH_CHARS),
        "status_code": row["status_code"],
        "user_agent": sanitize_text(row["user_agent"], MAX_USER_AGENT_CHARS),
    }


def build_facts(detection: Detection, rows: list[dict] | None = None) -> dict:
    """The facts payload of one detection, as a JSON-serialisable dict.

    `rows` lets a caller that already loaded the events avoid a second query."""
    if rows is None:
        rows = detection_event_rows(detection)  # 1 query
    events = [event_fact(row) for row in rows[:MAX_FACT_EVENTS]]
    return {
        "detection": {
            "id": detection.id,
            "kind": detection.kind,
            "source_ip": detection.source_ip,
            "window_start": format_timestamp(detection.window_start),
            "window_end": format_timestamp(detection.window_end),
            "event_count": detection.event_count,
            "severity": detection.severity,
            "details": _clean_details(detection.details),
        },
        # The numbers a claim may cite, under the exact kind names the verifier accepts.
        "counts": compute_counts(rows),
        "count_kinds": list(COUNT_KINDS),
        "events_total": len(rows),
        "events_listed": len(events),
        "events": events,
    }


def facts_to_json(facts: dict) -> str:
    """Compact JSON. ensure_ascii (the default) writes every non-ASCII character as \\uXXXX,
    so exotic Unicode tricks cannot reach the prompt."""
    return json.dumps(facts, separators=(",", ":"))
