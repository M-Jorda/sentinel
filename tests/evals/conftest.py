"""Fixtures for the evals tests: sample-derived cases (the fake models are in fakes.py)."""

import pytest

from evals.cases import build_cases
from incidents import tasks


@pytest.fixture
def sample_cases(make_source, sample_text, scenarios, celery_eager, db):
    """Upload + parse + detect the sample logs, then build the cases from them."""
    for kind, name in (("ssh_auth", "auth.log"), ("nginx_access", "access.log")):
        source = make_source(kind, sample_text(name), year=scenarios["year"], name=name)
        tasks.parse_log_source.apply(args=[source.id])
    created, skipped = build_cases()
    assert not skipped
    return created
