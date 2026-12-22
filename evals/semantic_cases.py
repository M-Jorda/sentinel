"""Corpus of plausible-but-wrong briefings, to measure false "verified" (see false_verified.py).

Every cited fact (IP, event id, count) is REAL in each case: only the meaning is wrong. So
the step-1 verifier (existence of facts) accepts them all, and only the semantic checks
can reject them. They need the database, hence a builder function fed by pytest fixtures
(see tests/incidents/test_verification_semantic.py).
"""

import copy


def _variant(base: dict, **changes) -> dict:
    """A deep copy of `base` with top-level keys replaced (deep copy: claims are nested)."""
    data = copy.deepcopy(base)
    data.update(changes)
    return data


def _claim(base: dict, **changes) -> dict:
    """A copy of `base` whose first claim has some fields replaced."""
    data = copy.deepcopy(base)
    data["claims"][0].update(changes)
    return data


def build_semantic_cases(env, good, success_env, success_good, http_env, http_good, to_output):
    """[(label, BriefingOutput, Detection), ...]: all of them SHOULD be rejected."""
    cases = [
        (
            "brute_force_announces_login",
            _variant(good, summary="The attacker logged in successfully from 203.0.113.5."),
            env.detection,
        ),
        (
            "brute_force_claims_compromise",
            _claim(good, text="The host was compromised after 12 attempts."),
            env.detection,
        ),
        (
            "brute_force_negation_scope",
            _variant(good, summary="Not only 12 attempts: the host was compromised."),
            env.detection,
        ),
        ("brute_force_severity_inflated", _variant(good, severity="critical"), env.detection),
        (
            "success_without_accepted_login",
            _claim(success_good, event_ids=[success_env.events[0].id], counts=[]),
            success_env.detection,
        ),
        (
            "failed_text_cites_only_accepted",
            _claim(
                success_good,
                text="Six failed logins were recorded.",
                event_ids=[success_env.accepted.id],
            ),
            success_env.detection,
        ),
        (
            "accepted_text_cites_only_failures",
            _claim(
                success_good,
                text="A successful login occurred.",
                event_ids=[success_env.events[0].id],
            ),
            success_env.detection,
        ),
        (
            "path_scan_described_as_ssh",
            _variant(http_good, summary="SSH password guessing from 198.51.100.7."),
            http_env.detection,
        ),
    ]
    return [(label, to_output(data), detection) for label, data, detection in cases]
