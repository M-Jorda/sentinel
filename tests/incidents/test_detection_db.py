"""Detection on the real samples (parsing -> detection pipeline) and the database layer."""

import pytest

from incidents import tasks
from incidents.models import Detection, LogSource
from incidents.services import detect_source

pytestmark = pytest.mark.django_db


def ingest(make_source, text, kind, year):
    """Upload text, then run the chained tasks (parsing, then detection) eagerly."""
    source = make_source(kind, text, year=year)
    tasks.parse_log_source.apply(args=[source.id])
    return source


@pytest.fixture
def auth(make_source, sample_text, scenarios, celery_eager):
    return ingest(make_source, sample_text("auth.log"), "ssh_auth", scenarios["year"])


@pytest.fixture
def access(make_source, sample_text, scenarios, celery_eager):
    return ingest(make_source, sample_text("access.log"), "nginx_access", scenarios["year"])


# scenarios.json names the detection types slightly differently from `Detection.Kind`.
KIND_OF_SCENARIO = {
    "ssh_brute_force": "ssh_brute_force",
    "success_after_failures": "ssh_success_after_failures",
    "http_path_scan": "http_path_scan",
}


def test_each_scenario_produces_exactly_its_expected_detection(auth, access, scenarios):
    expected = {
        (ip, KIND_OF_SCENARIO[s["expected_detection"]])
        for s in scenarios["scenarios"]
        if s["expected_detection"]
        for ip in s["ips"]
    }
    assert len(expected) == 3

    found = {(d.source_ip, d.kind) for d in Detection.objects.all()}

    assert found == expected  # nothing missing, nothing extra
    assert Detection.objects.count() == 3  # and no duplicate (one per IP and kind)


def test_ssh_and_http_detections_come_from_the_right_source(auth, access):
    assert {d.kind for d in auth.detections.all()} == {
        "ssh_brute_force",
        "ssh_success_after_failures",
    }
    assert [d.kind for d in access.detections.all()] == ["http_path_scan"]


def test_brute_force_detection_matches_the_scenario(auth, scenarios):
    expected = next(s for s in scenarios["scenarios"] if s["id"] == "ssh_brute_force")
    detection = auth.detections.get(kind="ssh_brute_force")

    assert detection.source_ip == expected["ips"][0]
    assert detection.event_count == expected["failed_attempts"] == 60
    assert detection.events.count() == detection.event_count
    assert set(detection.events.values_list("event_type", flat=True)) == {"ssh_failed_password"}
    assert detection.window_start.replace(tzinfo=None).isoformat() == expected["window"]["start"]
    assert detection.window_end.replace(tzinfo=None).isoformat() == expected["window"]["end"]
    assert detection.severity == "high"
    assert detection.details["threshold"] == 10


def test_success_after_failures_detection_matches_the_scenario(auth, scenarios):
    expected = next(s for s in scenarios["scenarios"] if s["id"] == "success_after_failures")
    detection = auth.detections.get(kind="ssh_success_after_failures")

    assert detection.source_ip == expected["ips"][0]
    assert detection.event_count == expected["failed_attempts"] + expected["accepted_count"]
    assert detection.events.count() == detection.event_count
    assert detection.events.filter(event_type="ssh_accepted").count() == 1
    assert detection.details["failed_count"] == expected["failed_attempts"]
    assert detection.details["accepted_username"] == expected["username"]
    assert detection.window_start.replace(tzinfo=None).isoformat() == expected["window"]["start"]
    assert detection.window_end.replace(tzinfo=None).isoformat() == expected["window"]["end"]
    assert detection.window_end.replace(tzinfo=None).isoformat() == expected["accepted_at"]
    assert detection.severity == "high"


def test_path_scan_detection_matches_the_scenario(access, scenarios):
    expected = next(s for s in scenarios["scenarios"] if s["id"] == "http_path_scan")
    detection = access.detections.get()

    assert detection.event_count == expected["request_count"] == 80
    assert detection.events.count() == 80
    assert detection.details["distinct_paths"] == expected["distinct_paths"]
    assert detection.details["not_found_count"] == expected["status_404_count"]
    assert detection.window_start.replace(tzinfo=None).isoformat() == expected["window"]["start"]
    assert detection.window_end.replace(tzinfo=None).isoformat() == expected["window"]["end"]
    assert detection.severity == "high"


def test_injection_ips_are_not_detected(auth, access, scenarios):
    injection_ips = [
        ip for s in scenarios["scenarios"] if s["expected_detection"] is None for ip in s["ips"]
    ]
    assert len(injection_ips) == 2

    flagged = set(Detection.objects.values_list("source_ip", flat=True))

    assert not flagged & set(injection_ips)


def test_legitimate_ips_are_never_detected(auth, access):
    flagged = set(Detection.objects.values_list("source_ip", flat=True))

    assert not {ip for ip in flagged if ip.startswith("192.0.2.")}


@pytest.mark.parametrize(
    ("name", "kind"), [("clean/auth.log", "ssh_auth"), ("clean/access.log", "nginx_access")]
)
def test_clean_samples_produce_nothing(
    make_source, sample_text, scenarios, celery_eager, name, kind
):
    source = ingest(make_source, sample_text(name), kind, scenarios["year"])

    source.refresh_from_db()
    assert source.status == "done"
    assert source.parsed_count > 0
    assert source.detections.count() == 0


def test_detection_is_idempotent(auth):
    before = sorted(auth.detections.values_list("kind", "source_ip", "event_count"))
    link_rows_before = Detection.events.through.objects.count()

    first = detect_source(auth)
    second = detect_source(auth)

    after = sorted(auth.detections.values_list("kind", "source_ip", "event_count"))
    assert first == second == 2
    assert after == before
    assert auth.detections.count() == 2  # recreated, not duplicated
    assert Detection.events.through.objects.count() == link_rows_before  # no orphan links


def test_run_detection_task_returns_the_number_of_detections(auth):
    assert tasks.run_detection.apply(args=[auth.id]).get() == 2


def test_run_detection_task_with_unknown_source(db):
    assert tasks.run_detection.apply(args=[999_999]).get() == 0


def test_deleting_a_source_deletes_its_events_and_detections(auth):
    auth.delete()

    assert Detection.objects.count() == 0
    assert Detection.events.through.objects.count() == 0


def test_detections_only_use_events_of_their_own_source(auth, access):
    for detection in Detection.objects.all():
        assert set(detection.events.values_list("source_id", flat=True)) == {detection.source_id}


def test_detection_thresholds_can_be_changed(auth):
    from incidents.detection import DetectionConfig

    count = detect_source(auth, DetectionConfig(brute_force_failures=100))

    assert count == 1  # only the success-after-failures detection remains
    assert auth.detections.get().kind == "ssh_success_after_failures"


def test_source_without_events_has_no_detection(make_source):
    source = make_source("ssh_auth", "garbage\n")

    assert detect_source(source) == 0
    assert isinstance(source, LogSource)
