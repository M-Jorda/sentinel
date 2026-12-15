"""Tests for the upload form and the upload view."""

import re

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from kombu.exceptions import OperationalError

from incidents import views
from incidents.forms import UploadForm
from incidents.models import LogSource

SSH_LINE = "Mar  4 03:12:36 web01 sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2\n"

SSH_BYTES = SSH_LINE.encode()


def form_for(filename="auth.log", content=SSH_BYTES, **data):
    data = {"kind": "ssh_auth", "year": "2026", **data}
    return UploadForm(data, {"file": SimpleUploadedFile(filename, content)})


@pytest.mark.django_db
def test_valid_upload():
    form = form_for(name="my log")

    assert form.is_valid(), form.errors
    source = form.save()
    assert source.name == "my log"
    assert source.status == "pending"
    assert source.year == 2026


@pytest.mark.django_db
def test_name_defaults_to_the_uploaded_filename():
    form = form_for(filename="auth.log")

    assert form.is_valid()
    assert form.cleaned_data["name"] == "auth.log"


@pytest.mark.parametrize("filename", ["auth.log", "AUTH.LOG", "notes.txt", "a.b.log"])
def test_accepted_extensions(filename):
    assert form_for(filename=filename).is_valid()


@pytest.mark.parametrize("filename", ["evil.exe", "auth.log.sh", "auth", "auth.zip", "x.php"])
def test_rejected_extensions(filename):
    form = form_for(filename=filename)

    assert not form.is_valid()
    assert "Only .log and .txt" in form.errors["file"][0]


def test_file_too_large(settings):
    settings.MAX_UPLOAD_BYTES = 100
    settings.MAX_UPLOAD_MB = 0

    form = form_for(content=b"a" * 101)

    assert not form.is_valid()
    assert "too large" in form.errors["file"][0]


def test_file_exactly_at_the_limit_is_accepted(settings):
    settings.MAX_UPLOAD_BYTES = 100

    assert form_for(content=b"a" * 100).is_valid()


def test_binary_file_is_rejected():
    form = form_for(content=b"PK\x03\x04\x00\x00binary")

    assert not form.is_valid()
    assert "binary" in form.errors["file"][0]


def test_empty_file_is_rejected():
    assert not form_for(content=b"").is_valid()


def test_missing_file_is_rejected():
    form = UploadForm({"kind": "ssh_auth", "year": "2026"}, {})

    assert not form.is_valid()
    assert "file" in form.errors


@pytest.mark.parametrize("year", ["1969", "2101", "abc", ""])
def test_invalid_year(year):
    assert not form_for(year=year).is_valid()


def test_invalid_kind():
    assert not form_for(kind="apache").is_valid()


@pytest.mark.django_db
def test_stored_name_is_random_and_ignores_the_client_filename():
    form = form_for(filename="../../etc/passwd.log")
    assert form.is_valid()

    source = form.save()

    assert re.fullmatch(r"logs/[0-9a-f]{32}\.log", source.file.name)
    assert "passwd" not in source.file.name
    assert source.name == "passwd.log"  # directory part dropped for display


# --- view -----------------------------------------------------------------------------


@pytest.mark.django_db
def test_upload_requires_login(client):
    response = client.get(reverse("upload"))

    assert response.status_code == 302
    assert response["Location"].startswith(reverse("login"))


@pytest.mark.django_db
def test_get_shows_the_form(logged_client):
    response = logged_client.get(reverse("upload"))

    assert response.status_code == 200
    assert b"<form" in response.content


def post_upload(client, content=SSH_BYTES, filename="auth.log"):
    return client.post(
        reverse("upload"),
        {"kind": "ssh_auth", "year": "2026", "file": SimpleUploadedFile(filename, content)},
    )


@pytest.mark.django_db
def test_upload_parses_and_detects_end_to_end(logged_client, celery_eager):
    response = post_upload(logged_client)

    source = LogSource.objects.get()
    assert response.status_code == 302
    assert response["Location"] == reverse("source_detail", args=[source.pk])
    assert source.status == "done"
    assert source.parsed_count == 1


@pytest.mark.django_db
def test_invalid_upload_shows_errors_and_creates_nothing(logged_client):
    response = post_upload(logged_client, filename="evil.exe")

    assert response.status_code == 200
    assert b"Only .log and .txt" in response.content
    assert LogSource.objects.count() == 0


@pytest.mark.django_db
def test_oversized_request_is_refused_before_reading_it(logged_client, settings):
    settings.MAX_UPLOAD_BYTES = 100

    # The test client computes CONTENT_LENGTH itself; extra keyword arguments override it.
    response = logged_client.post(
        reverse("upload"), {"kind": "ssh_auth"}, CONTENT_LENGTH="10000000"
    )

    assert response.status_code == 413
    assert LogSource.objects.count() == 0


@pytest.mark.django_db
def test_upload_when_the_broker_is_down_marks_the_source_failed(logged_client, monkeypatch):
    def broker_down(source_id):
        raise OperationalError("redis is down")

    monkeypatch.setattr(views.parse_log_source, "delay", broker_down)

    response = post_upload(logged_client)

    source = LogSource.objects.get()
    assert response.status_code == 302
    assert source.status == "failed"
    assert "broker" in source.error_message
