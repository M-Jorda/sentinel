"""Tests for the parse_log_source Celery task and the services behind it."""

import pytest

from incidents import services, tasks
from incidents.models import LogEvent, LogSource
from incidents.parsers.ssh import parse_ssh_file

AUTH = (
    "Mar  4 03:12:36 web01 sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2\n"
    "Mar  4 03:12:37 web01 sshd[2]: Invalid user admin from 203.0.113.5 port 23\n"
    "this line is not a log line\n"
    "\n"
    "Mar  4 03:12:40 web01 sshd[3]: Accepted password for bob from 198.51.100.23 port 24 ssh2\n"
)


@pytest.fixture
def no_chain(monkeypatch):
    """Record `run_detection.delay` calls instead of running them."""
    calls = []
    monkeypatch.setattr(tasks.run_detection, "delay", lambda source_id: calls.append(source_id))
    return calls


@pytest.mark.django_db
def test_task_parses_and_stores_events(make_source, no_chain):
    source = make_source("ssh_auth", AUTH)

    tasks.parse_log_source.apply(args=[source.id])

    source.refresh_from_db()
    assert source.status == "done"
    assert source.error_message == ""
    assert (source.total_lines, source.parsed_count, source.skipped_count) == (4, 3, 1)
    events = list(source.events.all())
    assert [e.line_number for e in events] == [1, 2, 5]  # blank line 4 counted in numbering
    assert [e.event_type for e in events] == [
        "ssh_failed_password",
        "ssh_invalid_user",
        "ssh_accepted",
    ]
    assert events[0].timestamp.tzinfo is not None
    assert events[0].username == "root"
    assert no_chain == [source.id]  # detection was queued once parsing succeeded


@pytest.mark.django_db
def test_task_uses_the_source_year(make_source, no_chain):
    source = make_source("ssh_auth", AUTH, year=2031)

    tasks.parse_log_source.apply(args=[source.id])

    assert source.events.first().timestamp.year == 2031


@pytest.mark.django_db
def test_task_parses_nginx(make_source, no_chain):
    line = '203.0.113.77 - - [04/Mar/2026:09:05:43 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl"\n'
    source = make_source("nginx_access", line)

    tasks.parse_log_source.apply(args=[source.id])

    event = source.events.get()
    assert (event.method, event.path, event.status_code) == ("GET", "/.env", 404)


@pytest.mark.django_db
def test_task_is_idempotent(make_source, no_chain):
    source = make_source("ssh_auth", AUTH)

    tasks.parse_log_source.apply(args=[source.id])
    tasks.parse_log_source.apply(args=[source.id])

    assert source.events.count() == 3


@pytest.mark.django_db
def test_task_inserts_in_batches(make_source, no_chain, settings):
    settings.PARSE_BATCH_SIZE = 2
    line = "Mar  4 03:12:36 web01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
    source = make_source("ssh_auth", line * 5)

    tasks.parse_log_source.apply(args=[source.id])

    # 5 lines have the same timestamp but different line numbers: all 5 are stored.
    assert source.events.count() == 5


@pytest.mark.django_db
def test_task_handles_invalid_utf8_and_nul_bytes(make_source, no_chain):
    content = (
        b"Mar  4 03:12:36 web01 sshd[1]: Failed password for invalid user caf\xe9 from "
        b"1.2.3.4 port 22 ssh2\n"
        b"Mar  4 03:12:37 web01 sshd[1]: Failed password for invalid user a\x00b from "
        b"1.2.3.4 port 22 ssh2\n"
    )
    source = make_source("ssh_auth", content)

    tasks.parse_log_source.apply(args=[source.id])

    source.refresh_from_db()
    assert source.status == "done"
    assert [e.username for e in source.events.all()] == ["caf�", "a�b"]


@pytest.mark.django_db
def test_task_hostile_usernames_are_stored_as_data(make_source, no_chain):
    line = (
        "Mar  4 03:12:36 web01 sshd[1]: Failed password for invalid user "
        "<script>alert(1)</script> from 1.2.3.4 port 22 ssh2\n"
    )
    source = make_source("ssh_auth", line)

    tasks.parse_log_source.apply(args=[source.id])

    assert source.events.get().username == "<script>alert(1)</script>"


@pytest.mark.django_db
def test_task_marks_failed_and_rolls_back_on_error(make_source, no_chain, monkeypatch, settings):
    settings.PARSE_BATCH_SIZE = 1  # every event is inserted as soon as it is parsed
    source = make_source("ssh_auth", AUTH)

    def parser_that_fails_midway(lines, year):
        yield from list(parse_ssh_file(lines, year))[:2]  # two events get inserted...
        raise RuntimeError("boom")  # ...then the parser fails: everything must roll back

    monkeypatch.setitem(services.PARSERS, "ssh_auth", parser_that_fails_midway)

    tasks.parse_log_source.apply(args=[source.id])

    source.refresh_from_db()
    assert source.status == "failed"
    assert source.error_message == "RuntimeError: boom"
    assert LogEvent.objects.count() == 0
    assert no_chain == []  # no detection after a failure


@pytest.mark.django_db
def test_task_marks_failed_when_the_file_is_missing(make_source, no_chain):
    source = make_source("ssh_auth", AUTH)
    source.file.storage.delete(source.file.name)

    tasks.parse_log_source.apply(args=[source.id])

    source.refresh_from_db()
    assert source.status == "failed"
    assert "FileNotFoundError" in source.error_message


@pytest.mark.django_db
def test_task_with_unknown_source_does_nothing(no_chain):
    tasks.parse_log_source.apply(args=[999_999])

    assert no_chain == []


@pytest.mark.django_db
def test_file_of_only_garbage_is_done_with_everything_skipped(make_source, no_chain):
    source = make_source("ssh_auth", "garbage\nmore garbage\n")

    tasks.parse_log_source.apply(args=[source.id])

    source.refresh_from_db()
    assert source.status == LogSource.Status.DONE
    assert (source.parsed_count, source.skipped_count) == (0, 2)


@pytest.mark.django_db
def test_line_number_constraint_prevents_duplicates(make_source, no_chain):
    from django.db import IntegrityError, transaction

    source = make_source("ssh_auth", AUTH)
    tasks.parse_log_source.apply(args=[source.id])
    existing = source.events.first()

    with pytest.raises(IntegrityError), transaction.atomic():
        LogEvent.objects.create(
            source=source,
            timestamp=existing.timestamp,
            source_ip="1.2.3.4",
            event_type="ssh_other",
            raw_line="x",
            line_number=existing.line_number,
        )
