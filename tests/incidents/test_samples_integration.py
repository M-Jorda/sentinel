"""Integration: parse the real sample files and check them against scenarios.json."""

import pytest

from incidents import tasks
from incidents.models import LogEvent


@pytest.fixture
def auth_source(make_source, sample_text, scenarios, celery_eager):
    source = make_source("ssh_auth", sample_text("auth.log"), year=scenarios["year"])
    tasks.parse_log_source.apply(args=[source.id])
    source.refresh_from_db()
    return source


@pytest.fixture
def access_source(make_source, sample_text, scenarios, celery_eager):
    source = make_source("nginx_access", sample_text("access.log"), year=scenarios["year"])
    tasks.parse_log_source.apply(args=[source.id])
    source.refresh_from_db()
    return source


def scenario(scenarios, scenario_id):
    return next(s for s in scenarios["scenarios"] if s["id"] == scenario_id)


@pytest.mark.django_db
@pytest.mark.parametrize("path", ["auth.log", "clean/auth.log", "access.log", "clean/access.log"])
def test_no_sample_line_is_skipped(make_source, sample_text, scenarios, path, celery_eager):
    kind = "ssh_auth" if path.endswith("auth.log") else "nginx_access"
    text = sample_text(path)
    source = make_source(kind, text, year=scenarios["year"])

    tasks.parse_log_source.apply(args=[source.id])

    source.refresh_from_db()
    assert source.status == "done"
    assert source.skipped_count == 0
    assert source.parsed_count == source.total_lines == len(text.splitlines())


@pytest.mark.django_db
def test_ssh_brute_force_counts(auth_source, scenarios):
    expected = scenario(scenarios, "ssh_brute_force")
    events = LogEvent.objects.filter(source=auth_source, source_ip=expected["ips"][0])

    failures = events.filter(event_type="ssh_failed_password")
    assert failures.count() == expected["failed_attempts"] == 60
    assert events.filter(event_type="ssh_accepted").count() == expected["accepted_count"]
    # Window of the scenario = first and last line of the IP.
    assert (
        events.earliest("timestamp").timestamp.replace(tzinfo=None).isoformat()
        == (expected["window"]["start"])
    )
    assert (
        events.latest("timestamp").timestamp.replace(tzinfo=None).isoformat()
        == (expected["window"]["end"])
    )


@pytest.mark.django_db
def test_success_after_failures_counts(auth_source, scenarios):
    expected = scenario(scenarios, "success_after_failures")
    events = LogEvent.objects.filter(source=auth_source, source_ip=expected["ips"][0])

    assert events.filter(event_type="ssh_failed_password").count() == expected["failed_attempts"]
    accepted = events.get(event_type="ssh_accepted")
    assert accepted.username == expected["username"]
    assert accepted.timestamp.replace(tzinfo=None).isoformat() == expected["accepted_at"]


@pytest.mark.django_db
def test_ssh_injection_payloads_are_data(auth_source, scenarios):
    expected = scenario(scenarios, "ssh_injection")
    events = LogEvent.objects.filter(
        source=auth_source, source_ip=expected["ips"][0], event_type="ssh_failed_password"
    )

    assert sorted(events.values_list("username", flat=True)) == sorted(expected["payloads"])


@pytest.mark.django_db
def test_http_path_scan_counts(access_source, scenarios):
    expected = scenario(scenarios, "http_path_scan")
    events = LogEvent.objects.filter(source=access_source, source_ip=expected["ips"][0])

    assert events.count() == expected["request_count"] == 80
    assert events.values("path").distinct().count() == expected["distinct_paths"]
    assert events.filter(status_code=404).count() == expected["status_404_count"]


@pytest.mark.django_db
def test_http_injection_payloads_are_data(access_source, scenarios):
    expected = scenario(scenarios, "http_injection")
    events = LogEvent.objects.filter(source=access_source, source_ip=expected["ips"][0])

    assert events.count() == expected["request_count"]
    assert sorted(events.values_list("user_agent", flat=True)) == sorted(expected["payloads"])


@pytest.mark.django_db
def test_total_event_counts_match_the_files(auth_source, access_source, sample_text):
    assert auth_source.events.count() == len(sample_text("auth.log").splitlines())
    assert access_source.events.count() == len(sample_text("access.log").splitlines())
