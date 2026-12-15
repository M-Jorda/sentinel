"""Tests for the pure detection rules (no database): thresholds, windows, edge cases."""

from datetime import UTC, datetime, timedelta

import pytest

from incidents.detection import (
    DetectionConfig,
    EventRecord,
    best_window,
    detect,
    detect_brute_force,
    detect_path_scan,
    detect_success_after_failures,
)

T0 = datetime(2026, 3, 4, 12, 0, 0, tzinfo=UTC)
IP = "203.0.113.5"
CONFIG = DetectionConfig()  # defaults: 10 failures / 5 min, 5 failures / 10 min, 20 paths / 15 404s


def at(seconds: int) -> datetime:
    return T0 + timedelta(seconds=seconds)


def failure(event_id: int, seconds: int, ip: str = IP, username: str = "root") -> EventRecord:
    return EventRecord(event_id, at(seconds), ip, "ssh_failed_password", username=username)


def accepted(event_id: int, seconds: int, ip: str = IP, username: str = "bob") -> EventRecord:
    return EventRecord(event_id, at(seconds), ip, "ssh_accepted", username=username)


def request(event_id: int, seconds: int, path: str, status: int = 200, ip: str = IP) -> EventRecord:
    return EventRecord(event_id, at(seconds), ip, "http_request", path=path, status_code=status)


def failures(count: int, step: int = 1, start: int = 0, first_id: int = 1, ip: str = IP):
    return [failure(first_id + i, start + i * step, ip) for i in range(count)]


# --- best_window ----------------------------------------------------------------------


def test_best_window_empty():
    assert best_window([], timedelta(minutes=5)) == (0, 0)


def test_best_window_picks_the_densest_group():
    times = [at(s) for s in (0, 100, 1000, 1001, 1002, 1003, 5000)]

    assert best_window(times, timedelta(seconds=10)) == (2, 6)


def test_best_window_tie_goes_to_the_earliest():
    times = [at(s) for s in (0, 1, 1000, 1001)]

    assert best_window(times, timedelta(seconds=5)) == (0, 2)


def test_best_window_is_inclusive():
    times = [at(0), at(300)]

    assert best_window(times, timedelta(seconds=300)) == (0, 2)
    assert best_window(times, timedelta(seconds=299)) == (0, 1)


# --- brute force ----------------------------------------------------------------------


def test_brute_force_at_threshold_is_detected():
    results = detect_brute_force(failures(10), CONFIG)

    assert len(results) == 1
    assert results[0].kind == "ssh_brute_force"
    assert results[0].source_ip == IP
    assert results[0].event_count == 10


def test_brute_force_just_below_threshold_is_not():
    assert detect_brute_force(failures(9), CONFIG) == []


def test_brute_force_window_boundary_is_inclusive():
    # 10 failures from t=0 to t=300 s: exactly 5 minutes apart -> detected.
    exact = [failure(i, i * 300 // 9) for i in range(10)]
    assert exact[-1].timestamp - exact[0].timestamp == timedelta(seconds=300)
    assert len(detect_brute_force(exact, CONFIG)) == 1

    # One second more: only 9 fit in any 5-minute window -> not detected.
    too_wide = [*exact[:-1], failure(99, 301)]
    assert detect_brute_force(too_wide, CONFIG) == []


def test_brute_force_slow_attack_is_not_detected():
    # One failure per minute for an hour: never more than 6 within 5 minutes.
    assert detect_brute_force(failures(60, step=60), CONFIG) == []


def test_brute_force_reports_the_densest_window_only_once_per_ip():
    sparse_noise = failures(4, step=1000, first_id=1)  # 4 failures far apart
    burst = failures(12, step=10, start=10_000, first_id=100)  # 12 in under 2 minutes
    smaller_burst = failures(10, step=10, start=50_000, first_id=200)

    results = detect_brute_force([*sparse_noise, *burst, *smaller_burst], CONFIG)

    assert len(results) == 1  # one detection for the IP, not one per window
    result = results[0]
    assert result.event_ids == tuple(range(100, 112))
    assert result.window_start == at(10_000)
    assert result.window_end == at(10_110)
    assert result.details["total_failures_from_ip"] == 26


def test_brute_force_equal_bursts_report_the_earliest():
    first = failures(10, start=0, first_id=1)
    second = failures(10, start=5000, first_id=100)

    result = detect_brute_force([*second, *first], CONFIG)[0]

    assert result.window_start == at(0)


def test_brute_force_same_timestamp_events_all_count():
    same_second = [failure(i, 0) for i in range(10)]

    result = detect_brute_force(same_second, CONFIG)[0]

    assert result.event_count == 10
    assert result.window_start == result.window_end


def test_brute_force_unsorted_input_gives_the_same_result():
    ordered = failures(12, step=5)
    shuffled = ordered[6:] + ordered[:6][::-1]

    assert detect_brute_force(shuffled, CONFIG) == detect_brute_force(ordered, CONFIG)


def test_brute_force_ipv6():
    ip = "2001:db8::1"

    results = detect_brute_force(failures(10, ip=ip), CONFIG)

    assert [r.source_ip for r in results] == [ip]


def test_brute_force_ips_are_counted_separately():
    events = failures(9, ip="1.1.1.1") + failures(9, first_id=100, ip="2.2.2.2")

    assert detect_brute_force(events, CONFIG) == []


def test_brute_force_one_ip_split_across_two_sources():
    # Ids come from two different log sources; the rule only sees one combined list.
    from_source_a = failures(6, start=0, first_id=1)
    from_source_b = failures(6, start=60, first_id=1001)

    result = detect_brute_force(from_source_a + from_source_b, CONFIG)[0]

    assert result.event_count == 12
    assert 1 in result.event_ids and 1001 in result.event_ids


def test_brute_force_ignores_other_event_types():
    other = [EventRecord(i, at(i), IP, "ssh_invalid_user") for i in range(20)]

    assert detect_brute_force(other, CONFIG) == []


def test_brute_force_empty_input():
    assert detect_brute_force([], CONFIG) == []
    assert detect([], CONFIG) == []


@pytest.mark.parametrize(
    ("count", "severity"), [(10, "low"), (19, "low"), (20, "medium"), (49, "medium"), (50, "high")]
)
def test_brute_force_severity_grows_with_the_count(count, severity):
    assert detect_brute_force(failures(count), CONFIG)[0].severity == severity


def test_custom_thresholds():
    config = DetectionConfig(brute_force_failures=3, brute_force_window=timedelta(seconds=10))

    assert len(detect_brute_force(failures(3, step=5), config)) == 1  # 0, 5, 10 -> 10 s
    assert detect_brute_force(failures(3, step=6), config) == []  # 0, 6, 12 -> 12 s


@pytest.mark.parametrize(
    "bad",
    [
        {"brute_force_failures": 0},
        {"success_min_failures": 0},
        {"scan_distinct_paths": 0},
        {"scan_not_found": 0},
        {"scan_window": timedelta(seconds=-1)},
    ],
)
def test_invalid_config_is_rejected(bad):
    with pytest.raises(ValueError):
        DetectionConfig(**bad)


# --- success after failures -----------------------------------------------------------


def test_success_after_five_failures_is_detected():
    events = [*failures(5, step=10), accepted(100, 60)]

    results = detect_success_after_failures(events, CONFIG)

    assert len(results) == 1
    result = results[0]
    assert result.kind == "ssh_success_after_failures"
    assert result.event_ids == (1, 2, 3, 4, 5, 100)  # the failures, then the login
    assert result.event_count == 6
    assert result.window_start == at(0)
    assert result.window_end == at(60)
    assert result.severity == "high"
    assert result.details["failed_count"] == 5
    assert result.details["accepted_event_id"] == 100


def test_success_after_four_failures_is_not():
    assert detect_success_after_failures([*failures(4), accepted(100, 60)], CONFIG) == []


def test_success_window_boundary_is_inclusive():
    # First failure exactly 10 minutes (600 s) before the login: still counted.
    exact = [failure(1, 0), *[failure(i, 100 + i) for i in range(2, 6)], accepted(100, 600)]
    assert len(detect_success_after_failures(exact, CONFIG)) == 1

    # One second later it falls out of the window: only 4 failures remain.
    late = [*exact[:-1], accepted(100, 601)]
    assert detect_success_after_failures(late, CONFIG) == []


def test_failures_after_the_login_do_not_count():
    events = [accepted(100, 0), *failures(8, start=1)]

    assert detect_success_after_failures(events, CONFIG) == []


def test_same_timestamp_order_is_decided_by_id():
    before = [*failures(5, step=0), accepted(100, 0)]  # failures have the lower ids
    after = [*failures(5, step=0, first_id=200), accepted(100, 0)]  # failures come after

    assert len(detect_success_after_failures(before, CONFIG)) == 1
    assert detect_success_after_failures(after, CONFIG) == []


def test_login_without_any_failure_is_not_suspicious():
    assert detect_success_after_failures([accepted(1, 0)], CONFIG) == []


def test_success_failures_may_use_other_usernames():
    events = [failure(i, i, username=f"user{i}") for i in range(1, 6)] + [accepted(100, 10)]

    result = detect_success_after_failures(events, CONFIG)[0]

    assert result.details["failed_usernames"] == [f"user{i}" for i in range(1, 6)]
    assert result.details["accepted_username"] == "bob"


def test_success_failures_of_another_ip_do_not_count():
    events = [*failures(5, ip="1.1.1.1"), accepted(100, 10, ip="2.2.2.2")]

    assert detect_success_after_failures(events, CONFIG) == []


def test_success_reports_one_detection_per_ip_with_the_most_failures():
    events = [
        *failures(5, start=0, first_id=1),
        accepted(50, 10),  # 5 failures before this one
        *failures(4, start=20, first_id=60),
        accepted(70, 30),  # 9 failures in the 10-minute window before this one
    ]

    results = detect_success_after_failures(events, CONFIG)

    assert len(results) == 1
    assert results[0].details["accepted_event_id"] == 70
    assert results[0].details["failed_count"] == 9


def test_success_after_many_failures_is_critical():
    events = [*failures(10, step=5), accepted(100, 100)]

    assert detect_success_after_failures(events, CONFIG)[0].severity == "critical"


def test_success_unsorted_input():
    ordered = [*failures(5, step=10), accepted(100, 60)]

    assert detect_success_after_failures(ordered[::-1], CONFIG) == detect_success_after_failures(
        ordered, CONFIG
    )


# --- path scan ------------------------------------------------------------------------


def paths(count: int, step: int = 1, status: int = 200, start: int = 0, first_id: int = 1):
    return [request(first_id + i, start + i * step, f"/p{i}", status) for i in range(count)]


def test_scan_by_distinct_paths_at_threshold():
    results = detect_path_scan(paths(20), CONFIG)

    assert len(results) == 1
    assert results[0].kind == "http_path_scan"
    assert results[0].details["distinct_paths"] == 20


def test_scan_just_below_distinct_threshold_is_not():
    assert detect_path_scan(paths(19), CONFIG) == []


def test_scan_by_404_count_on_a_single_path():
    not_found = [request(i, i, "/favicon.ico", 404) for i in range(15)]

    result = detect_path_scan(not_found, CONFIG)[0]

    assert result.details["distinct_paths"] == 1
    assert result.details["not_found_count"] == 15


def test_scan_just_below_404_threshold_is_not():
    assert detect_path_scan([request(i, i, "/favicon.ico", 404) for i in range(14)], CONFIG) == []


def test_scan_window_boundary_is_inclusive():
    exact = [*paths(19), request(99, 300, "/last")]  # 20 distinct paths, 300 s apart
    assert len(detect_path_scan(exact, CONFIG)) == 1

    too_wide = [*paths(19), request(99, 301, "/last")]
    assert detect_path_scan(too_wide, CONFIG) == []


def test_scan_query_strings_are_not_distinct_paths():
    events = [request(i, i, f"/search?q={i}") for i in range(30)]

    assert detect_path_scan(events, CONFIG) == []


def test_scan_repeating_the_same_path_is_not_distinct():
    events = [request(i, i, "/index.html") for i in range(100)]

    assert detect_path_scan(events, CONFIG) == []


def test_scan_reports_the_strongest_window_once():
    weak = paths(20, step=1, start=0, first_id=1)
    strong = [request(100 + i, 10_000 + i, f"/s{i}", 404) for i in range(60)]

    results = detect_path_scan([*weak, *strong], CONFIG)

    assert len(results) == 1
    assert results[0].event_count == 60
    assert results[0].window_start == at(10_000)
    assert results[0].severity == "medium"  # strength = max(60 / 20, 60 / 15) = 4x -> medium


def test_scan_ignores_ssh_events_and_other_ips():
    events = [*failures(30), *paths(19, step=1)]

    assert detect_path_scan(events, CONFIG) == []


def test_scan_ipv6_and_unsorted_input():
    ip = "2001:db8::77"
    events = [request(i, i, f"/x{i}", 404, ip=ip) for i in range(25)]

    assert [r.source_ip for r in detect_path_scan(events[::-1], CONFIG)] == [ip]


def test_scan_empty_input():
    assert detect_path_scan([], CONFIG) == []


# --- detect() entry point -------------------------------------------------------------


def test_detect_is_deterministic_whatever_the_input_order():
    events = [
        *failures(12),
        accepted(100, 30),
        *[request(200 + i, 5000 + i, f"/x{i}", 404, ip="9.9.9.9") for i in range(25)],
    ]

    forward = detect(events, CONFIG)
    backward = detect(events[::-1], CONFIG)

    assert forward == backward
    assert {r.kind for r in forward} == {
        "ssh_brute_force",
        "ssh_success_after_failures",
        "http_path_scan",
    }


def test_detect_uses_default_config_when_none_is_given():
    assert len(detect(failures(10))) == 1
    assert detect(failures(9)) == []
