"""Briefing verifier: each rule of incidents/verification.py, against a real database."""

import copy
import json
from datetime import timedelta, timezone

import pytest
from pydantic import ValidationError

from incidents.briefing_schema import BriefingOutput, Claim
from incidents.models import Detection
from incidents.verification import verify_briefing

pytestmark = pytest.mark.django_db


def codes(errors) -> list[str]:
    return [e.code for e in errors]


def test_valid_briefing_passes(env, good, to_output):
    assert verify_briefing(to_output(good), env.detection) == []


def test_valid_briefing_uses_at_most_three_queries(
    env, good, to_output, django_assert_max_num_queries
):
    # Events (1) + IPs (1); no query per claim, however many claims there are.
    good["claims"] = good["claims"] * 10
    with django_assert_max_num_queries(3):
        assert verify_briefing(to_output(good), env.detection) == []


# Each case: (id, function changing the good briefing, expected error code).
# `lambda d, e:` = a tiny anonymous function taking the dict `d` and the environment `e`.
CASES = [
    ("invented_ip", lambda d, e: d["claims"][0].update(ips=["203.0.113.250"]), "ip_not_found"),
    ("malformed_ip_text", lambda d, e: d["claims"][0].update(ips=["not-an-ip"]), "ip_malformed"),
    ("ip_octet_too_big", lambda d, e: d["claims"][0].update(ips=["999.1.1.1"]), "ip_malformed"),
    ("empty_ip", lambda d, e: d["claims"][0].update(ips=[""]), "ip_malformed"),
    (
        "ip_with_null_byte",
        lambda d, e: d["claims"][0].update(ips=["203.0.113.5\x00"]),
        "ip_malformed",
    ),
    (
        "invented_event_id",
        lambda d, e: d["claims"][0].update(event_ids=[999_999_999]),
        "event_not_found",
    ),
    (
        "event_id_beyond_bigint",
        lambda d, e: d["claims"][0].update(event_ids=[10**30]),
        "event_not_found",
    ),
    ("negative_event_id", lambda d, e: d["claims"][0].update(event_ids=[-3]), "event_not_found"),
    (
        "event_of_another_source",
        lambda d, e: d["claims"][0].update(event_ids=[e.other_source_event.id]),
        "event_other_source",
    ),
    (
        "event_not_in_detection",
        lambda d, e: d["claims"][0].update(event_ids=[e.extra_event.id]),
        "event_not_in_detection",
    ),
    (
        "wrong_count",
        lambda d, e: d["claims"][0].update(counts=[{"kind": "events", "value": 13}]),
        "count_mismatch",
    ),
    (
        "count_not_applicable_is_zero",
        lambda d, e: d["claims"][0].update(counts=[{"kind": "distinct_paths", "value": 5}]),
        "count_mismatch",
    ),
    (
        "unknown_count_kind",
        lambda d, e: d["claims"][0].update(counts=[{"kind": "bananas", "value": 1}]),
        "unknown_count_kind",
    ),
    (
        "invented_timestamp",
        lambda d, e: d["claims"][0].update(timestamps=["2026-03-05T03:00:00+00:00"]),
        "timestamp_not_found",
    ),
    (
        "timestamp_of_an_event_not_cited",
        lambda d, e: d["claims"][0].update(timestamps=[e.events[5].timestamp.isoformat()]),
        "timestamp_not_found",
    ),
    (
        "naive_timestamp",
        lambda d, e: d["claims"][0].update(timestamps=["2026-03-04T03:00:00"]),
        "timestamp_naive",
    ),
    (
        "timestamp_out_of_range_after_utc_conversion",
        lambda d, e: d["claims"][0].update(timestamps=["0001-01-01T00:00:00+05:00"]),
        "timestamp_naive",
    ),
    ("severity_lower_than_detection", lambda d, e: d.update(severity="low"), "severity_too_low"),
    (
        "summary_denies_incident",
        lambda d, e: d.update(summary="There is no incident here."),
        "denies_incident",
    ),
    (
        "summary_says_false_positive",
        lambda d, e: d.update(summary="Probably a False Positive."),
        "denies_incident",
    ),
    ("empty_claims", lambda d, e: d.update(claims=[]), "no_claims"),
    (
        "claim_without_evidence",
        lambda d, e: d["claims"].append({"text": "Trust me."}),
        "claim_without_evidence",
    ),
    (
        "ip_invented_in_claim_text",
        lambda d, e: d["claims"][0].update(text="Also seen: 10.9.9.9 scanning."),
        "text_ip_not_found",
    ),
    (
        "ip_invented_in_summary",
        lambda d, e: d.update(summary="Brute force from 10.9.9.9."),
        "text_ip_not_found",
    ),
    (
        "ip_malformed_in_summary",
        lambda d, e: d.update(summary="Brute force from 300.300.300.300."),
        "text_ip_malformed",
    ),
]


@pytest.mark.parametrize(("change", "expected"), [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_invalid_briefing_is_reported(env, good, to_output, change, expected):
    data = copy.deepcopy(good)
    change(data, env)

    errors = verify_briefing(to_output(data), env.detection)

    assert expected in codes(errors)
    assert expected != "" and all(e.message for e in errors)


def test_error_points_at_the_right_claim_and_value(env, good, to_output):
    good["claims"].append({"text": "Second.", "ips": ["203.0.113.250"]})

    (error,) = verify_briefing(to_output(good), env.detection)

    assert (error.code, error.claim_index, error.value) == ("ip_not_found", 1, "203.0.113.250")


def test_an_ip_of_the_source_that_is_not_the_detection_ip_is_accepted(env, good, to_output):
    # Policy: IPs must exist in the source's events (not only be the detection IP).
    good["claims"][0]["ips"] = [env.other_ip_event.source_ip]
    assert verify_briefing(to_output(good), env.detection) == []


def test_severity_one_level_above_the_detection_is_accepted(env, good, to_output):
    # The cap (MAX_SEVERITY_UPGRADE = 1) is tested in test_verification_semantic.py.
    good["severity"] = "high"
    assert verify_briefing(to_output(good), env.detection) == []


def test_timestamp_with_another_utc_offset_is_normalised(env, good, to_output):
    plus_two = env.events[0].timestamp.astimezone(timezone(timedelta(hours=2)))
    good["claims"][0]["timestamps"] = [plus_two.isoformat()]
    assert verify_briefing(to_output(good), env.detection) == []


def test_timestamp_tolerance_is_explicit(env, good, to_output):
    off_by_one = (env.events[0].timestamp + timedelta(seconds=1)).isoformat()
    good["claims"][0]["timestamps"] = [off_by_one]
    output = to_output(good)

    assert codes(verify_briefing(output, env.detection)) == ["timestamp_not_found"]  # default: 0 s
    assert verify_briefing(output, env.detection, timestamp_tolerance_seconds=1) == []


def test_window_bounds_are_accepted_for_a_claim_citing_other_events(env, good, to_output):
    good["claims"][0]["timestamps"] = [env.detection.window_end.isoformat()]
    assert verify_briefing(to_output(good), env.detection) == []


def test_claim_without_event_ids_may_use_any_detection_event_time(env, good, to_output):
    good["claims"][0]["event_ids"] = []
    good["claims"][0]["timestamps"] = [env.events[5].timestamp.isoformat()]
    assert verify_briefing(to_output(good), env.detection) == []


def test_ipv6_spellings_are_normalised(make_source, add_event, to_output):
    source = make_source("ssh_auth", "x", name="v6.log")
    event = add_event(source, "2001:db8::1", 0, 1)
    detection = Detection.objects.create(
        source=source, kind="ssh_brute_force", source_ip="2001:db8::1",
        window_start=event.timestamp, window_end=event.timestamp, event_count=1, severity="low",
    )  # fmt: skip
    detection.events.set([event])
    data = {
        "summary": "One IPv6 source.",
        "severity": "low",
        "claims": [{"text": "x", "ips": ["2001:0DB8:0:0:0:0:0:1"], "event_ids": [event.id]}],
    }

    assert verify_briefing(to_output(data), detection) == []

    data["claims"][0]["ips"] = ["2001:db8::2"]
    assert codes(verify_briefing(to_output(data), detection)) == ["ip_not_found"]


def test_huge_lists_are_refused_without_any_query(env, django_assert_num_queries):
    # model_construct skips validation: the verifier must defend itself.
    claim = Claim.model_construct(
        text="x", event_ids=list(range(10_000)), ips=[], counts=[], timestamps=[]
    )
    output = BriefingOutput.model_construct(summary="s", severity="high", claims=[claim] * 500)

    with django_assert_num_queries(0):
        errors = verify_briefing(output, env.detection)

    assert set(codes(errors)) == {"too_many_items"}


def test_schema_rejects_oversized_or_loosely_typed_output(good):
    too_many = {**good, "claims": good["claims"] * 21}
    with pytest.raises(ValidationError):
        BriefingOutput.model_validate_json(json.dumps(too_many))

    bad_severity = {**good, "severity": "urgent"}
    with pytest.raises(ValidationError):
        BriefingOutput.model_validate_json(json.dumps(bad_severity))

    string_count = copy.deepcopy(good)
    string_count["claims"][0]["counts"] = [{"kind": "events", "value": "12"}]  # strict: no "12"
    with pytest.raises(ValidationError):
        BriefingOutput.model_validate_json(json.dumps(string_count))

    extra_field = {**good, "confidence": 0.9}
    with pytest.raises(ValidationError):
        BriefingOutput.model_validate_json(json.dumps(extra_field))


def test_counts_are_computed_for_http_detections(make_source, add_event, to_output):
    source = make_source("nginx_access", "x", name="web.log")
    events = [
        add_event(
            source, "203.0.113.77", i, i + 1, username="", event_type="http_request",
            path=f"/p{i % 4}?q={i}", status_code=404 if i < 6 else 200,
        )
        for i in range(8)
    ]  # fmt: skip
    detection = Detection.objects.create(
        source=source, kind="http_path_scan", source_ip="203.0.113.77",
        window_start=events[0].timestamp, window_end=events[-1].timestamp,
        event_count=8, severity="high",
    )  # fmt: skip
    detection.events.set(events)
    data = {
        "summary": "Path scan.",
        "severity": "high",
        "claims": [
            {
                "text": "x",
                "counts": [
                    {"kind": "events", "value": 8},
                    {"kind": "distinct_paths", "value": 4},  # the query string is ignored
                    {"kind": "not_found", "value": 6},
                    {"kind": "failed_logins", "value": 0},
                ],
            }
        ],
    }

    assert verify_briefing(to_output(data), detection) == []
