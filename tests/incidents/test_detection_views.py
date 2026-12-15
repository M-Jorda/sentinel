"""Tests for the detection list and detail pages."""

import re

import pytest
from django.urls import reverse

from incidents import tasks

pytestmark = pytest.mark.django_db


@pytest.fixture
def pipeline(make_source, sample_text, scenarios, celery_eager):
    """Upload both samples; detections are created by the chained task."""
    year = scenarios["year"]
    sources = []
    for name, kind in (("auth.log", "ssh_auth"), ("access.log", "nginx_access")):
        source = make_source(kind, sample_text(name), year=year, name=name)
        tasks.parse_log_source.apply(args=[source.id])
        sources.append(source)
    return sources


def listed(client, **params):
    response = client.get(reverse("detection_list"), params)
    assert response.status_code == 200
    return list(response.context["page"])


def test_list_requires_login(client):
    assert client.get(reverse("detection_list")).status_code == 302


def test_list_shows_all_detections(logged_client, pipeline):
    detections = listed(logged_client)

    assert {d.kind for d in detections} == {
        "ssh_brute_force",
        "ssh_success_after_failures",
        "http_path_scan",
    }


def test_filter_by_kind(logged_client, pipeline):
    assert [d.kind for d in listed(logged_client, kind="http_path_scan")] == ["http_path_scan"]


def test_filter_by_severity(logged_client, pipeline):
    high = {d.kind for d in listed(logged_client, severity="high")}

    assert high == {"ssh_brute_force", "ssh_success_after_failures", "http_path_scan"}
    assert listed(logged_client, severity="critical") == []


def test_filter_by_ip_and_source(logged_client, pipeline):
    auth, access = pipeline

    assert [d.source_ip for d in listed(logged_client, ip="203.0.113.5")] == ["203.0.113.5"]
    assert {d.source_id for d in listed(logged_client, source=access.pk)} == {access.pk}


def test_invalid_filter_value_shows_an_error(logged_client, pipeline):
    response = logged_client.get(reverse("detection_list"), {"kind": "nonsense"})

    assert response.status_code == 200
    assert list(response.context["page"]) == []
    assert b"Select a valid choice" in response.content


def test_detail_shows_the_triggering_events(logged_client, pipeline):
    auth, _ = pipeline
    detection = auth.detections.get(kind="ssh_success_after_failures")

    response = logged_client.get(reverse("detection_detail", args=[detection.pk]))

    body = response.content.decode()
    assert response.status_code == 200
    assert "198.51.100.23" in body
    # One link to /events/<id>/ per event row (the "?ip=" links do not match this pattern).
    assert len(re.findall(r'href="/events/\d+/"', body)) == detection.event_count
    assert "Accepted" in body or "SSH accepted login" in body
    assert "?ip=198.51.100.23" in body  # link to the IP's events


def test_detail_limits_the_events_table(logged_client, pipeline, monkeypatch):
    from incidents import views

    monkeypatch.setattr(views, "DETECTION_EVENTS_SHOWN", 5)
    detection = pipeline[0].detections.get(kind="ssh_brute_force")

    response = logged_client.get(reverse("detection_detail", args=[detection.pk]))

    assert b"Showing the first 5 of 60 events" in response.content
    assert len(list(response.context["events"])) == 5


def test_detail_404(logged_client, db):
    assert logged_client.get(reverse("detection_detail", args=[999999])).status_code == 404


def test_hostile_usernames_in_detection_pages_are_escaped(logged_client, make_source, celery_eager):
    lines = "".join(
        f"Mar  4 03:12:{n:02d} web01 sshd[1]: Failed password for invalid user "
        f"<script>alert({n})</script> from 203.0.113.5 port 22 ssh2\n"
        for n in range(12)
    )
    source = make_source("ssh_auth", lines)
    tasks.parse_log_source.apply(args=[source.id])
    detection = source.detections.get()

    for url in (
        reverse("detection_detail", args=[detection.pk]),
        reverse("detection_list"),
        reverse("source_detail", args=[source.pk]),
    ):
        body = logged_client.get(url).content.decode()
        assert "<script>alert" not in body
    detail = logged_client.get(reverse("detection_detail", args=[detection.pk])).content.decode()
    assert "&lt;script&gt;alert(" in detail
