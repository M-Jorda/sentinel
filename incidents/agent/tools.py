"""Read-only tools of the investigation agent, scoped to ONE detection.

Safety design:
* The model never chooses the detection or the IP: the `Toolbox` is built for one detection
  and only reads that detection's events. Cited IDs therefore stay verifiable.
* No tool writes anything. A tool never raises: a bad call returns `{"error": ...}`, which is
  shown to the model as an observation so it can correct itself.
* Whatever a tool returns is DATA. Attacker-controlled text (usernames, paths, user agents)
  is sanitised and capped with the same helpers as the briefing facts.
"""

import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from incidents.briefing_facts import MAX_PATH_CHARS, event_fact, sanitize_text
from incidents.models import Detection, LogEvent
from incidents.verification import compute_counts, detection_event_rows

logger = logging.getLogger(__name__)

MAX_EVENTS_PER_CALL = 15
MAX_OFFSET = 1_000_000
TOP_VALUES_SHOWN = 10
MAX_VALUE_CHARS = 80
MAX_ERROR_DETAILS = 3

# `extra="forbid"`: an argument the tool does not know is an error, not silently ignored.
FORBID = ConfigDict(extra="forbid")


class NoArgs(BaseModel):
    model_config = FORBID


class ListEventsArgs(BaseModel):
    model_config = FORBID

    event_type: str | None = None
    offset: int = Field(default=0, ge=0, le=MAX_OFFSET)
    limit: int = Field(default=10, ge=1, le=MAX_EVENTS_PER_CALL)

    @field_validator("event_type")
    @classmethod
    def _known_event_type(cls, value: str | None) -> str | None:
        # A field_validator runs after the type check; raising ValueError becomes a
        # pydantic validation error (and so an "error" observation for the model).
        if value is not None and value not in LogEvent.EventType.values:
            raise ValueError(f"event_type must be one of {list(LogEvent.EventType.values)}")
        return value


class TopValuesArgs(BaseModel):
    model_config = FORBID

    field: str

    @field_validator("field")
    @classmethod
    def _known_field(cls, value: str) -> str:
        if value not in ("username", "path", "user_agent"):
            raise ValueError("field must be one of ['username', 'path', 'user_agent']")
        return value


@dataclass(frozen=True)
class Tool:
    description: str
    args_model: type[BaseModel]
    run: Callable[[Any], dict]


class Toolbox:
    """The tools over a fixed set of events and their true counts.

    Two ways to build one: `from_detection` (production: the rows come from the database,
    read once) and `from_facts` (benchmark: the rows come from a frozen `EvalCase`, so the
    agent sees exactly what the plain pipeline is given).
    """

    def __init__(self, rows: list[dict], counts: dict[str, int]) -> None:
        self._rows = rows
        self.rows = rows  # read by the caller (agent header) to avoid a second query
        self._counts = counts
        self._tools: dict[str, Tool] = {
            "get_counts": Tool(
                "Counts of the detection's events: events, failed_logins, accepted_logins, "
                "distinct_usernames, distinct_paths, not_found. Takes no argument.",
                NoArgs,
                self._get_counts,
            ),
            "list_events": Tool(
                f"List events of the detection, oldest first, at most {MAX_EVENTS_PER_CALL} per "
                "call. Arguments: event_type (optional: ssh_failed_password, ssh_invalid_user, "
                "ssh_accepted, ssh_other, http_request), offset (default 0), limit (default 10).",
                ListEventsArgs,
                self._list_events,
            ),
            "top_values": Tool(
                f"The {TOP_VALUES_SHOWN} most frequent values of one field among the events, "
                "with their counts. Argument: field = username, path or user_agent.",
                TopValuesArgs,
                self._top_values,
            ),
        }

    @classmethod
    def from_detection(cls, detection: Detection) -> "Toolbox":
        rows = detection_event_rows(detection)  # 1 query
        return cls(rows, compute_counts(rows))

    @classmethod
    def from_facts(cls, facts: dict) -> "Toolbox":
        """Tools over a frozen facts payload (`build_facts`): its listed events and its counts.

        The counts cover ALL the detection's events; the listed events are at most
        `MAX_FACT_EVENTS`, so `list_events` / `top_values` only see those.
        """
        rows = [
            {**event, "timestamp": datetime.fromisoformat(event["timestamp"])}
            for event in facts["events"]
        ]
        return cls(rows, dict(facts["counts"]))

    def describe(self) -> list[dict]:
        """Name and description of each tool (static text, safe for the system prompt)."""
        return [{"name": name, "description": t.description} for name, t in self._tools.items()]

    def call(self, name: str, args: dict[str, Any] | None) -> dict:
        """Run one tool. Never raises: a problem is returned as {"error": ...}."""
        tool = self._tools.get(name)
        if tool is None:
            return {
                "error": f"unknown tool {sanitize_text(name, 50)!r}",
                "available_tools": list(self._tools),
            }
        try:
            parsed = tool.args_model.model_validate(args or {})
        except ValidationError as exc:
            # include_input=False: do not echo what the model sent back to it verbatim.
            details = [
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}"
                for e in exc.errors(include_input=False, include_url=False)[:MAX_ERROR_DETAILS]
            ]
            return {"error": "invalid arguments", "details": details}
        try:
            return tool.run(parsed)
        except Exception:  # noqa: BLE001 - a tool bug must not crash the investigation
            logger.exception("agent tool %s failed", name)
            return {"error": "tool failed"}

    # --- the tools ----------------------------------------------------------------------

    def _get_counts(self, args: NoArgs) -> dict:
        return {"counts": self._counts}

    def _list_events(self, args: ListEventsArgs) -> dict:
        rows = self._rows
        if args.event_type is not None:
            rows = [r for r in rows if r["event_type"] == args.event_type]
        page = rows[args.offset : args.offset + args.limit]
        return {
            "total_matching": len(rows),
            "offset": args.offset,
            "events": [event_fact(row) for row in page],
        }

    def _top_values(self, args: TopValuesArgs) -> dict:
        values = (str(row[args.field]) for row in self._rows)
        if args.field == "path":
            values = (v.split("?", 1)[0] for v in values)  # same normalisation as the counts
        counter = Counter(v for v in values if v)  # Counter(iterable) counts each distinct value
        limit = MAX_PATH_CHARS if args.field == "path" else MAX_VALUE_CHARS
        return {
            "field": args.field,
            "distinct_values": len(counter),
            "top": [
                {"value": sanitize_text(value, limit), "count": count}
                for value, count in counter.most_common(TOP_VALUES_SHOWN)
            ],
        }
