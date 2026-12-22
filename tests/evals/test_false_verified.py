"""Tests of the false-verified measurement harness (with a fake verifier)."""

from evals.false_verified import false_verified_rate


def fake_verify(output, detection):
    return [] if output == "accepted" else ["error"]


def test_counts_cases_the_verifier_accepts():
    cases = [("a", "accepted", None), ("b", "rejected", None), ("c", "accepted", None)]
    report = false_verified_rate(cases, fake_verify)
    assert (report.total, report.false_verified) == (3, 2)
    assert report.missed == ("a", "c")
    assert report.rate == 2 / 3


def test_empty_corpus_has_rate_zero():
    assert false_verified_rate([], fake_verify).rate == 0.0
