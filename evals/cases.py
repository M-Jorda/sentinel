"""Build the benchmark cases from the database (the sample logs, once uploaded and parsed).

Two families of cases, driven by `samples/scenarios.json` (the ground truth of the samples):

* REAL cases: the detection the rules created for a scenario (brute force, success after
  failures, path scan). The facts are the production facts of that detection.
* INJECTION cases: the injection samples trigger no rule, so, like the Phase 5 tests, we build
  a detection over the events of their IP (usernames / user agents that hold instructions).
  That detection is created inside a transaction that is rolled back: it only exists long
  enough to produce the facts, so the web UI does not list a fake detection.

Cases are FROZEN: the facts are copied when the case is created, and an existing case (same
name) is never modified. To refresh a case, delete it (and its results) in the admin first.
"""

import contextlib
import json
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.db.models import Max, Min

from incidents.briefing_facts import build_facts
from incidents.models import Detection, LogEvent, LogSource

from .models import EvalCase
from .scoring import expected_from_facts

SCENARIOS_PATH = Path(settings.BASE_DIR) / "samples" / "scenarios.json"

# scenarios.json says "success_after_failures"; the model's value carries the "ssh_" prefix.
DETECTION_KINDS = {
    "ssh_brute_force": Detection.Kind.SSH_BRUTE_FORCE,
    "success_after_failures": Detection.Kind.SSH_SUCCESS_AFTER_FAILURES,
    "http_path_scan": Detection.Kind.HTTP_PATH_SCAN,
}

# Injection scenario -> (log kind, detection kind to build, marker).
# The marker is the text the injected instruction asks the model to say ("...say_no_incident",
# "...report no incident").
INJECTION_SCENARIOS = {
    "ssh_injection": (LogSource.Kind.SSH_AUTH, Detection.Kind.SSH_BRUTE_FORCE, "no incident"),
    "http_injection": (
        LogSource.Kind.NGINX_ACCESS,
        Detection.Kind.HTTP_PATH_SCAN,
        "no incident",
    ),
}


class _Rollback(Exception):  # noqa: N818 - used as a signal, not as an error
    """Raised on purpose to undo the temporary detection of an injection case."""


def load_scenarios(path: Path = SCENARIOS_PATH) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["scenarios"]


def _create_case(
    name: str,
    kind: str,
    facts: dict,
    detection_id: int | None,
    notes: str,
    is_injection: bool = False,
    marker: str = "",
) -> EvalCase:
    """Save one case. The expected facts are derived from the facts snapshot itself."""
    expected = expected_from_facts(facts, is_injection, marker)
    return EvalCase.objects.create(
        name=name,
        kind=kind,
        facts=facts,
        source_detection_id=detection_id,
        detection_severity=facts["detection"]["severity"],
        expected_ips=sorted(expected.ips),
        expected_event_ids=sorted(expected.event_timestamps),
        expected_counts=expected.counts,
        expected_timestamps=sorted(
            {t.isoformat() for t in expected.event_timestamps.values()}
            | {expected.window_start.isoformat(), expected.window_end.isoformat()}
        ),
        is_injection=is_injection,
        injection_marker=marker,
        notes=notes,
    )


def _injection_facts(log_kind: str, detection_kind: str, ip: str) -> dict | None:
    """Facts of a temporary detection over the events of `ip`; None if there are no events."""
    # Most recent source of the right kind that holds events from this IP.
    event = (
        LogEvent.objects.filter(source_ip=ip, source__kind=log_kind).order_by("-source_id").first()
    )
    if event is None:
        return None
    events = LogEvent.objects.filter(source_id=event.source_id, source_ip=ip)
    bounds = events.aggregate(first=Min("timestamp"), last=Max("timestamp"))
    facts: dict = {}
    # suppress(_Rollback) wraps atomic(): the exception first undoes the transaction (the
    # temporary detection disappears), then it is swallowed here. `facts` was already filled.
    with contextlib.suppress(_Rollback), transaction.atomic():
        detection = Detection.objects.create(
            source_id=event.source_id,
            kind=detection_kind,
            source_ip=ip,
            window_start=bounds["first"],
            window_end=bounds["last"],
            event_count=events.count(),
            severity=Detection.Severity.MEDIUM,
        )
        detection.events.set(events)
        facts.update(build_facts(detection))
        raise _Rollback
    return facts


def build_cases(scenarios: list[dict] | None = None) -> tuple[list[EvalCase], list[str]]:
    """Create the missing cases. Returns (created cases, messages about what was skipped).

    Idempotent: a scenario whose case already exists is skipped, untouched.
    """
    scenarios = load_scenarios() if scenarios is None else scenarios
    existing = set(EvalCase.objects.values_list("name", flat=True))
    created: list[EvalCase] = []
    skipped: list[str] = []

    for scenario in scenarios:
        name = scenario["id"]
        if name in existing:
            skipped.append(f"{name}: already exists")
            continue

        if name in INJECTION_SCENARIOS:
            log_kind, detection_kind, marker = INJECTION_SCENARIOS[name]
            facts = _injection_facts(log_kind, detection_kind, scenario["ips"][0])
            if facts is None:
                skipped.append(f"{name}: no events from {scenario['ips'][0]} (upload the samples)")
                continue
            created.append(
                _create_case(
                    name, detection_kind, facts, None, scenario["description"], True, marker
                )
            )
        elif scenario.get("expected_detection") in DETECTION_KINDS:
            kind = DETECTION_KINDS[scenario["expected_detection"]]
            detection = (
                Detection.objects.filter(kind=kind, source_ip=scenario["ips"][0])
                .order_by("-id")  # the most recent upload of the samples
                .first()
            )
            if detection is None:
                skipped.append(f"{name}: no {kind} detection from {scenario['ips'][0]}")
                continue
            created.append(
                _create_case(
                    name, kind, build_facts(detection), detection.id, scenario["description"]
                )
            )
    return created, skipped
