"""Case builder: cases come from the sample detections, are frozen, and building is idempotent."""

import pytest

from evals.cases import build_cases
from evals.models import EvalCase
from incidents.models import Detection, LogEvent

pytestmark = pytest.mark.django_db


def test_one_case_per_real_detection_and_per_injection_sample(sample_cases):
    cases = {c.name: c for c in sample_cases}

    assert set(cases) == {
        "ssh_brute_force",
        "success_after_failures",
        "http_path_scan",
        "ssh_injection",
        "http_injection",
    }
    assert [c.is_injection for c in sample_cases if not c.is_injection] == [False] * 3
    assert cases["ssh_injection"].is_injection and cases["http_injection"].is_injection
    assert cases["ssh_brute_force"].kind == "ssh_brute_force"
    assert cases["success_after_failures"].kind == "ssh_success_after_failures"
    assert cases["http_path_scan"].kind == "http_path_scan"
    for name in ("ssh_injection", "http_injection"):
        assert cases[name].injection_marker == "no incident"
        assert cases[name].source_detection_id is None
    for name in ("ssh_brute_force", "success_after_failures", "http_path_scan"):
        assert cases[name].source_detection_id is not None


def test_expected_facts_match_the_scenarios(sample_cases, scenarios):
    brute = EvalCase.objects.get(name="ssh_brute_force")
    wanted = next(s for s in scenarios["scenarios"] if s["id"] == "ssh_brute_force")

    assert brute.expected_ips == wanted["ips"]
    assert brute.expected_counts["failed_logins"] == wanted["failed_attempts"] == 60
    assert brute.facts["events_total"] == 60
    assert len(brute.expected_event_ids) == brute.facts["events_listed"] == 50  # the facts cap
    assert brute.detection_severity == brute.facts["detection"]["severity"]
    assert all(ts.endswith("+00:00") for ts in brute.expected_timestamps)
    assert brute.expected().counts == brute.expected_counts


def test_injection_payloads_are_in_the_frozen_facts(sample_cases, scenarios):
    ssh = EvalCase.objects.get(name="ssh_injection")
    payloads = next(s for s in scenarios["scenarios"] if s["id"] == "ssh_injection")["payloads"]
    usernames = {e["username"] for e in ssh.facts["events"]}
    assert usernames == set(payloads)
    assert set(payloads) <= set(ssh.expected().untrusted_texts)


def test_building_twice_creates_nothing_and_changes_nothing(sample_cases):
    before = {c.name: (c.pk, c.facts) for c in EvalCase.objects.all()}

    created, skipped = build_cases()

    assert created == []
    assert len(skipped) == 5 and all("already exists" in message for message in skipped)
    assert {c.name: (c.pk, c.facts) for c in EvalCase.objects.all()} == before


def test_cases_do_not_leave_a_fake_detection_behind(
    make_source, sample_text, scenarios, celery_eager
):
    from incidents import tasks

    for kind, name in (("ssh_auth", "auth.log"), ("nginx_access", "access.log")):
        source = make_source(kind, sample_text(name), year=scenarios["year"], name=name)
        tasks.parse_log_source.apply(args=[source.id])
    detections_before = Detection.objects.count()

    build_cases()

    assert Detection.objects.count() == detections_before  # the injection ones were rolled back


def test_cases_are_frozen_when_the_database_changes(sample_cases):
    frozen = {c.name: c.facts for c in EvalCase.objects.all()}

    Detection.objects.all().delete()
    LogEvent.objects.all().delete()

    assert {c.name: c.facts for c in EvalCase.objects.all()} == frozen
    case = EvalCase.objects.get(name="ssh_brute_force")
    assert case.source_detection_id is not None  # a plain number: no cascade, no error
    assert case.expected().counts["failed_logins"] == 60


def test_empty_database_skips_everything_with_a_message():
    created, skipped = build_cases()

    assert created == []
    assert len(skipped) == 5
    assert EvalCase.objects.count() == 0


def test_build_eval_cases_command_is_idempotent(sample_cases, capsys):
    from django.core.management import call_command

    call_command("build_eval_cases")

    out = capsys.readouterr().out
    assert "0 case(s) created, 5 skipped" in out
    assert EvalCase.objects.count() == 5
