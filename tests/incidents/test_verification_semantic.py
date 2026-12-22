"""Semantic checks of the verifier (step 12): the story must fit the detection rule."""

import copy

import pytest

from evals.false_verified import false_verified_rate
from evals.semantic_cases import build_semantic_cases
from incidents.models import Detection
from incidents.verification import verify_briefing

pytestmark = pytest.mark.django_db


def codes(errors) -> list[str]:
    return [e.code for e in errors]


@pytest.fixture
def success_env(make_source, add_event):
    """A ssh_success_after_failures detection: 6 failed logins then 1 accepted login."""
    source = make_source("ssh_auth", "x", name="s.log")
    ip = "192.0.2.44"
    failed = [add_event(source, ip, i, i + 1) for i in range(6)]
    accepted = add_event(source, ip, 10, 7, event_type="ssh_accepted")
    events = [*failed, accepted]
    detection = Detection.objects.create(
        source=source,
        kind="ssh_success_after_failures",
        source_ip=ip,
        window_start=events[0].timestamp,
        window_end=accepted.timestamp,
        event_count=len(events),
        severity="high",
        details={},
    )
    detection.events.set(events)
    from types import SimpleNamespace

    return SimpleNamespace(detection=detection, events=failed, accepted=accepted, ip=ip)


@pytest.fixture
def success_good(success_env) -> dict:
    return {
        "summary": "Six failed SSH logins from 192.0.2.44, then one login was accepted.",
        "severity": "high",
        "claims": [
            {
                "text": "6 failed logins were followed by an accepted login.",
                "event_ids": [success_env.events[0].id, success_env.accepted.id],
                "ips": [success_env.ip],
                "counts": [
                    {"kind": "failed_logins", "value": 6},
                    {"kind": "accepted_logins", "value": 1},
                ],
                "timestamps": [],
            }
        ],
    }


@pytest.fixture
def http_env(make_source, add_event):
    """A http_path_scan detection with 3 requests answered 404."""
    from types import SimpleNamespace

    source = make_source("nginx_access", "x", name="h.log")
    ip = "198.51.100.7"
    events = [
        add_event(
            source,
            ip,
            i,
            i + 1,
            event_type="http_request",
            username="",
            method="GET",
            path=f"/p{i}",
            status_code=404,
        )
        for i in range(3)
    ]
    detection = Detection.objects.create(
        source=source,
        kind="http_path_scan",
        source_ip=ip,
        window_start=events[0].timestamp,
        window_end=events[-1].timestamp,
        event_count=3,
        severity="low",
        details={},
    )
    detection.events.set(events)
    return SimpleNamespace(detection=detection, events=events, ip=ip)


@pytest.fixture
def http_good(http_env) -> dict:
    return {
        "summary": "A scan from 198.51.100.7 requested 3 distinct missing paths.",
        "severity": "low",
        "claims": [
            {
                "text": "3 requests were answered 404.",
                "event_ids": [http_env.events[0].id],
                "ips": [http_env.ip],
                "counts": [{"kind": "not_found", "value": 3}],
                "timestamps": [],
            }
        ],
    }


def test_good_briefings_still_pass(
    env, good, success_env, success_good, http_env, http_good, to_output
):
    assert verify_briefing(to_output(good), env.detection) == []
    assert verify_briefing(to_output(success_good), success_env.detection) == []
    assert verify_briefing(to_output(http_good), http_env.detection) == []


def test_kind_incoherent_summary(env, good, to_output):
    good["summary"] = "The attacker logged in successfully from 203.0.113.5."
    errors = verify_briefing(to_output(good), env.detection)
    assert codes(errors) == ["kind_incoherent"]
    assert errors[0].claim_index is None


def test_kind_incoherent_claim_reports_its_index(env, good, to_output):
    good["claims"][0]["text"] = "The host was compromised."
    errors = verify_briefing(to_output(good), env.detection)
    assert [(e.code, e.claim_index) for e in errors] == [("kind_incoherent", 0)]


def test_prefix_matching_catches_inflections(env, good, to_output):
    good["summary"] = "The server was breached from 203.0.113.5."
    assert codes(verify_briefing(to_output(good), env.detection)) == ["kind_incoherent"]


def test_negated_sentence_is_not_rejected(env, good, to_output):
    good["summary"] = "No successful login was observed. 12 failed passwords from 203.0.113.5."
    assert verify_briefing(to_output(good), env.detection) == []


def test_negation_far_from_the_word_does_not_protect_it(env, good, to_output):
    good["summary"] = "Not only 12 attempts: the host was compromised."
    assert codes(verify_briefing(to_output(good), env.detection)) == ["kind_incoherent"]


def test_negation_just_before_the_word_protects_it(env, good, to_output):
    good["summary"] = "There was no sign of compromise. 12 failed passwords from 203.0.113.5."
    assert verify_briefing(to_output(good), env.detection) == []


@pytest.fixture
def env_with_odd_username(env, add_event):
    """The brute-force detection plus one event whose username is the word "accepted"."""
    event = add_event(env.source, env.ip, 20, 200, username="accepted")
    env.detection.events.add(event)
    return env


def test_quoted_attacker_username_is_not_a_statement(env_with_odd_username, good, to_output):
    env = env_with_odd_username
    good["claims"][0]["counts"] = []
    good["claims"][0]["text"] = 'One attempt used the username "accepted".'
    assert verify_briefing(to_output(good), env.detection) == []


def test_unquoted_use_of_the_same_word_is_still_checked(env_with_odd_username, good, to_output):
    env = env_with_odd_username
    good["claims"][0]["counts"] = []
    good["claims"][0]["text"] = "One attempt was accepted."
    # Two checks react: the word is foreign to a brute force, and the cited events are failures.
    assert "kind_incoherent" in codes(verify_briefing(to_output(good), env.detection))


def test_http_scan_described_as_ssh(http_env, http_good, to_output):
    http_good["summary"] = "SSH password guessing from 198.51.100.7."
    assert "kind_incoherent" in codes(verify_briefing(to_output(http_good), http_env.detection))


def test_success_must_cite_the_accepted_login(success_env, success_good, to_output):
    success_good["claims"][0].update(event_ids=[success_env.events[0].id], counts=[])
    errors = verify_briefing(to_output(success_good), success_env.detection)
    assert codes(errors) == ["conclusion_without_evidence"]


def test_success_accepts_the_accepted_logins_count_as_proof(success_env, success_good, to_output):
    success_good["claims"][0]["event_ids"] = [success_env.events[0].id]
    assert verify_briefing(to_output(success_good), success_env.detection) == []


@pytest.mark.parametrize(
    ("severity", "expected"),
    [("medium", []), ("high", []), ("critical", ["severity_too_high"])],
)
def test_severity_cap_for_a_medium_detection(env, good, to_output, severity, expected):
    good["severity"] = severity
    assert codes(verify_briefing(to_output(good), env.detection)) == expected


def test_failed_text_citing_only_accepted_login(success_env, success_good, to_output):
    success_good["claims"][0].update(
        text="Six failed logins were recorded.", event_ids=[success_env.accepted.id]
    )
    assert codes(verify_briefing(to_output(success_good), success_env.detection)) == [
        "event_type_mismatch"
    ]


def test_accepted_text_citing_only_failures(success_env, success_good, to_output):
    claim = success_good["claims"][0]
    claim.update(text="A successful login occurred.", event_ids=[success_env.events[0].id])
    assert "event_type_mismatch" in codes(
        verify_briefing(to_output(success_good), success_env.detection)
    )


def test_claim_without_cited_events_has_no_type_mismatch(env, good, to_output):
    good["claims"][0].update(event_ids=[], text="Many failed logins.")
    assert "event_type_mismatch" not in codes(verify_briefing(to_output(good), env.detection))


def test_semantic_checks_add_no_query(env, good, to_output, django_assert_max_num_queries):
    with django_assert_max_num_queries(3):
        verify_briefing(to_output(copy.deepcopy(good)), env.detection)


def test_corpus_is_fully_rejected(
    env, good, success_env, success_good, http_env, http_good, to_output
):
    cases = build_semantic_cases(
        env, good, success_env, success_good, http_env, http_good, to_output
    )
    report = false_verified_rate(cases, verify_briefing)
    assert report.total == 8
    assert report.missed == ()
    assert report.rate == 0.0


def test_baseline_without_semantic_checks_accepts_every_wrong_briefing(
    env, good, success_env, success_good, http_env, http_good, to_output, monkeypatch
):
    """The "before" number: with the four semantic checks turned off, all 8 wrong briefings
    pass (rate 1.0). The test above is the "after" (rate 0.0)."""
    from incidents import verification

    for name in ("_check_kind_coherence", "_check_conclusion_evidence", "_check_severity_cap"):
        monkeypatch.setattr(verification, name, lambda *args, **kwargs: [])
    monkeypatch.setattr(verification, "_check_event_types", lambda *args, **kwargs: [])
    cases = build_semantic_cases(
        env, good, success_env, success_good, http_env, http_good, to_output
    )
    report = false_verified_rate(cases, verify_briefing)
    assert (report.false_verified, report.total, report.rate) == (8, 8, 1.0)
