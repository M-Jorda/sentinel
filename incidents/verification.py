"""Briefing verifier: every fact an LLM briefing cites must exist in the database.

The model's text is never trusted. `verify_briefing` returns a list of precise errors; an
empty list means "verified". It never raises on odd model output: it reports it.

POLICY (each rule is a decision, documented here and tested):

* Event IDs: a cited ID must be one of the events LINKED TO THE DETECTION (the triggering
  set). This is stricter than "same source": the facts given to the model contain only
  those events, so citing any other one means the model made it up. The error code tells
  the cases apart: `event_not_found` (no such row), `event_other_source` (a row of another
  file), `event_not_in_detection` (same file, but not a triggering event).
* IPs: must parse with `ipaddress` (IPv6 spellings are normalised, so `2001:DB8::1` equals
  `2001:db8:0::1`) and must exist as `source_ip` in the detection's source. IPs written
  inside the summary / claim text (IPv4 literals) get the same check.
* Counts: only the kinds in `COUNT_KINDS` are checkable; they are computed from the
  detection's events. An unknown kind is an error (never silently ignored). A kind that is
  not applicable (e.g. `distinct_paths` on an SSH detection) has the true value 0.
* Timestamps: must be timezone-aware (naive = error), are normalised to UTC, and must equal
  (within `TIMESTAMP_TOLERANCE_SECONDS`, default 0) the timestamp of one of the events the
  claim cites, or the detection window start / end. A claim citing no event may use the
  timestamp of any event of the detection. "Anywhere inside the window" is NOT enough:
  an invented time inside the window would pass.
* Severity: may not be below the detection's own severity (`MAX_SEVERITY_DOWNGRADE` = 0
  levels). Higher is allowed.
* "No incident": a Detection exists, so a summary that says there is none (phrases in
  `DENIAL_PHRASES`) is rejected. Deterministic substring matching: simple on purpose.
* Evidence: a briefing needs at least one claim, and every claim must cite at least one
  event, IP, count or timestamp.

Known limit: the free text of a claim is not understood. Only IPv4 literals in it are
checked; other numbers and names in prose are not.
"""

import ipaddress
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from .briefing_schema import (
    MAX_CLAIMS,
    MAX_COUNTS_PER_CLAIM,
    MAX_EVENT_IDS_PER_CLAIM,
    MAX_IPS_PER_CLAIM,
    MAX_TIMESTAMPS_PER_CLAIM,
    BriefingOutput,
)
from .models import Detection, LogEvent

TIMESTAMP_TOLERANCE_SECONDS = 0
MAX_SEVERITY_DOWNGRADE = 0
MAX_ERROR_VALUE_CHARS = 200
# PostgreSQL integer columns are 64-bit: a bigger ID would make the query itself fail.
MAX_DB_ID = 2**63 - 1

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# The count kinds a briefing may cite, all computed by `compute_counts`.
COUNT_KINDS = (
    "events",  # events linked to the detection
    "failed_logins",  # of those: failed SSH passwords
    "accepted_logins",  # of those: accepted SSH logins
    "distinct_usernames",  # distinct usernames among the SSH events
    "distinct_paths",  # distinct HTTP paths, query string removed (same as the detection rule)
    "not_found",  # HTTP requests answered 404
)

DENIAL_PHRASES = (
    "no incident",
    "no security incident",
    "nothing suspicious",
    "no suspicious",
    "no threat",
    "not malicious",
    "false positive",
    "benign",
    "legitimate activity",
    "no attack",
    "nothing to report",
)

# Four groups of 1-3 digits separated by dots. Word boundaries avoid matching inside words.
IPV4_IN_TEXT = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


@dataclass(frozen=True)  # frozen = immutable value object; `asdict` gives a plain dict (JSON)
class VerificationError:
    """One precise problem found in a briefing.

    `claim_index` is the position of the claim (0-based), or None for a problem of the
    briefing as a whole (summary, severity, number of claims).
    """

    code: str
    claim_index: int | None
    message: str
    value: str = ""  # the offending value, as text (may contain attacker-controlled text)

    def to_dict(self) -> dict:
        return asdict(self)


def _error(
    code: str, claim_index: int | None, message: str, value: object = ""
) -> VerificationError:
    return VerificationError(code, claim_index, message, str(value)[:MAX_ERROR_VALUE_CHARS])


# --- Facts computed from the database -----------------------------------------------------


def detection_event_rows(detection: Detection) -> list[dict]:
    """All events linked to the detection, oldest first, as plain dicts: ONE query.

    `.values()` returns dicts instead of model objects (lighter than full instances).
    """
    return list(
        detection.events.order_by("timestamp", "id").values(
            "id", "timestamp", "event_type", "username", "path", "status_code", "user_agent"
        )
    )


def compute_counts(rows: list[dict]) -> dict[str, int]:
    """The checkable counts (see `COUNT_KINDS`) of a detection, from its event rows."""
    types = LogEvent.EventType
    http = [r for r in rows if r["event_type"] == types.HTTP_REQUEST]
    ssh = [r for r in rows if r["event_type"] != types.HTTP_REQUEST]
    return {
        "events": len(rows),
        "failed_logins": sum(r["event_type"] == types.SSH_FAILED_PASSWORD for r in rows),
        "accepted_logins": sum(r["event_type"] == types.SSH_ACCEPTED for r in rows),
        # A set comprehension keeps each distinct value once.
        "distinct_usernames": len({r["username"] for r in ssh}),
        "distinct_paths": len({r["path"].split("?", 1)[0] for r in http}),
        "not_found": sum(r["status_code"] == 404 for r in rows),
    }


def _to_utc(value: datetime) -> datetime | None:
    """Normalise an aware datetime to UTC. None if it cannot be (naive, or out of range)."""
    if value.tzinfo is None or value.utcoffset() is None:
        return None
    try:
        return value.astimezone(UTC)
    except (OverflowError, ValueError):  # e.g. year 1 with a positive offset
        return None


def _normalise_ip(text: str) -> str | None:
    """Canonical text of an IP address, or None if the string is not an IP address."""
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


# --- The verifier -------------------------------------------------------------------------


def verify_briefing(
    output: BriefingOutput,
    detection: Detection,
    timestamp_tolerance_seconds: int = TIMESTAMP_TOLERANCE_SECONDS,
) -> list[VerificationError]:
    """Check a briefing against the database. Empty list = every cited fact is real.

    Queries: 1 for the detection's events, 1 only if some cited event is not among them
    (to tell "does not exist" from "other source"), 1 for all cited IPs. Never one per claim.
    """
    errors: list[VerificationError] = []

    # 1. Size limits, re-checked here because the object may not come from pydantic.
    #    Done first: a huge briefing must not cost a single query.
    errors += _check_sizes(output)
    if errors:
        return errors

    if not output.claims:
        errors.append(_error("no_claims", None, "The briefing has no claims."))

    # 2. The facts we compare against.
    rows = detection_event_rows(detection)
    event_by_id = {row["id"]: row for row in rows}
    real_counts = compute_counts(rows)

    # 3. Whole-briefing rules.
    errors += _check_severity(output, detection)
    errors += _check_denial(output)

    # 4. Claim by claim. IPs are only collected here and checked in one query below.
    ip_checks: list[tuple[int | None, str, str, str]] = []  # (claim, origin, raw, normalised)
    for index, claim in enumerate(output.claims):
        if not (claim.event_ids or claim.ips or claim.counts or claim.timestamps):
            errors.append(_error("claim_without_evidence", index, "The claim cites no fact."))
        errors += _check_events(index, claim.event_ids, event_by_id, detection)
        errors += _check_counts(index, claim.counts, real_counts)
        errors += _check_timestamps(
            index, claim, event_by_id, rows, detection, timestamp_tolerance_seconds
        )
        errors += _collect_ips(index, "claim", claim.ips, ip_checks)
        errors += _collect_ips(index, "text", IPV4_IN_TEXT.findall(claim.text), ip_checks)
    errors += _collect_ips(None, "text", IPV4_IN_TEXT.findall(output.summary), ip_checks)

    errors += _check_ips_exist(ip_checks, detection)
    return errors


def _check_sizes(output: BriefingOutput) -> list[VerificationError]:
    errors = []
    if len(output.claims) > MAX_CLAIMS:
        errors.append(_error("too_many_items", None, f"More than {MAX_CLAIMS} claims."))
    for index, claim in enumerate(output.claims[:MAX_CLAIMS]):
        for name, items, limit in (
            ("event_ids", claim.event_ids, MAX_EVENT_IDS_PER_CLAIM),
            ("ips", claim.ips, MAX_IPS_PER_CLAIM),
            ("counts", claim.counts, MAX_COUNTS_PER_CLAIM),
            ("timestamps", claim.timestamps, MAX_TIMESTAMPS_PER_CLAIM),
        ):
            if len(items) > limit:
                errors.append(_error("too_many_items", index, f"More than {limit} {name}."))
    return errors


def _check_severity(output: BriefingOutput, detection: Detection) -> list[VerificationError]:
    wanted = SEVERITY_ORDER[detection.severity]
    given = SEVERITY_ORDER.get(output.severity)
    if given is None or given < wanted - MAX_SEVERITY_DOWNGRADE:
        message = f"Severity is below the detection's severity ({detection.severity})."
        return [_error("severity_too_low", None, message, output.severity)]
    return []


def _check_denial(output: BriefingOutput) -> list[VerificationError]:
    summary = output.summary.lower()
    for phrase in DENIAL_PHRASES:
        if phrase in summary:
            message = "The summary says there is no incident, but a detection exists."
            return [_error("denies_incident", None, message, phrase)]
    return []


def _check_events(
    index: int, event_ids: list[int], event_by_id: dict[int, dict], detection: Detection
) -> list[VerificationError]:
    errors = []
    unknown = [i for i in event_ids if i not in event_by_id]
    # IDs outside the database integer range cannot exist: skip them in the query.
    queryable = [i for i in unknown if isinstance(i, int) and 0 < i <= MAX_DB_ID]
    # in_bulk({ids}) = ONE query returning {id: object}. only() loads just what we need.
    others = LogEvent.objects.only("id", "source_id").in_bulk(queryable) if queryable else {}
    for event_id in unknown:
        other = others.get(event_id)
        if other is None:
            errors.append(_error("event_not_found", index, "No such event.", event_id))
        elif other.source_id != detection.source_id:
            errors.append(_error("event_other_source", index, "Event of another file.", event_id))
        else:
            message = "Event exists but is not one of the detection's events."
            errors.append(_error("event_not_in_detection", index, message, event_id))
    return errors


def _check_counts(index: int, counts: list, real_counts: dict[str, int]) -> list[VerificationError]:
    errors = []
    for count in counts:
        if count.kind not in COUNT_KINDS:
            message = f"Unknown count kind (allowed: {', '.join(COUNT_KINDS)})."
            errors.append(_error("unknown_count_kind", index, message, count.kind))
        elif count.value != real_counts[count.kind]:
            message = f"Wrong count for {count.kind}: the database says {real_counts[count.kind]}."
            errors.append(_error("count_mismatch", index, message, f"{count.kind}={count.value}"))
    return errors


def _check_timestamps(
    index: int,
    claim,
    event_by_id: dict[int, dict],
    rows: list[dict],
    detection: Detection,
    tolerance_seconds: int,
) -> list[VerificationError]:
    if not claim.timestamps:
        return []
    cited = [event_by_id[i]["timestamp"] for i in claim.event_ids if i in event_by_id]
    # With cited events: their timestamps; without: any event of the detection.
    allowed = cited if claim.event_ids else [row["timestamp"] for row in rows]
    allowed = [*allowed, detection.window_start, detection.window_end]

    errors = []
    for value in claim.timestamps:
        utc = _to_utc(value)
        if utc is None:
            message = "Timestamp is not timezone-aware (or out of range)."
            errors.append(_error("timestamp_naive", index, message, value.isoformat()))
        elif not any(abs((utc - ok).total_seconds()) <= tolerance_seconds for ok in allowed):
            message = "Timestamp matches no cited event nor the detection window bounds."
            errors.append(_error("timestamp_not_found", index, message, utc.isoformat()))
    return errors


def _collect_ips(
    index: int | None,
    origin: str,
    raw_ips: list[str],
    ip_checks: list[tuple[int | None, str, str, str]],
) -> list[VerificationError]:
    """Parse IPs now (malformed -> error); keep the valid ones for the one-query check."""
    errors = []
    for raw in raw_ips:
        normalised = _normalise_ip(raw)
        if normalised is None:
            code = "ip_malformed" if origin == "claim" else "text_ip_malformed"
            errors.append(_error(code, index, "Not an IP address.", raw))
        else:
            ip_checks.append((index, origin, raw, normalised))
    return errors


def _check_ips_exist(
    ip_checks: list[tuple[int | None, str, str, str]], detection: Detection
) -> list[VerificationError]:
    if not ip_checks:
        return []
    wanted = {normalised for _, _, _, normalised in ip_checks}
    # One query for all IPs. Results are normalised too: the database and the model may
    # spell the same IPv6 address differently.
    found = {
        _normalise_ip(ip)
        for ip in LogEvent.objects.filter(source_id=detection.source_id, source_ip__in=wanted)
        .values_list("source_ip", flat=True)
        .distinct()
    }
    return [
        _error(
            "ip_not_found" if origin == "claim" else "text_ip_not_found",
            index,
            "No event from this IP in the source.",
            raw,
        )
        for index, origin, raw, normalised in ip_checks
        if normalised not in found
    ]
