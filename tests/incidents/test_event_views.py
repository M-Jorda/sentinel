"""Tests for the events list/detail views: filters, pagination, query count, escaping."""

from datetime import UTC, datetime

import pytest
from django.urls import reverse

from incidents.models import LogEvent, LogSource


def make_event(source, line_number, **kwargs):
    defaults = {
        "timestamp": datetime(2026, 3, 4, 10, 0, 0, tzinfo=UTC),
        "source_ip": "203.0.113.5",
        "event_type": "ssh_failed_password",
        "username": "root",
        "raw_line": "raw",
    }
    return LogEvent.objects.create(source=source, line_number=line_number, **{**defaults, **kwargs})


@pytest.fixture
def source(db):
    return LogSource.objects.create(name="auth.log", kind="ssh_auth", file="logs/x.log")


@pytest.fixture
def events(source):
    other = LogSource.objects.create(name="web.log", kind="nginx_access", file="logs/y.log")
    return {
        "ssh_early": make_event(source, 1, timestamp=datetime(2026, 3, 4, 8, 0, tzinfo=UTC)),
        "ssh_late": make_event(
            source,
            2,
            timestamp=datetime(2026, 3, 4, 20, 0, tzinfo=UTC),
            source_ip="198.51.100.23",
            event_type="ssh_accepted",
            username="bob",
        ),
        "v6": make_event(source, 3, source_ip="2001:db8::1", username="Carol-Smith"),
        "http": make_event(
            other, 1, source_ip="192.0.2.31", event_type="http_request", username="", path="/x"
        ),
    }


def listed_ids(client, **params):
    response = client.get(reverse("event_list"), params)
    assert response.status_code == 200
    return {event.pk for event in response.context["page"]}


def ids(events, *names):
    return {events[name].pk for name in names}


@pytest.mark.django_db
def test_list_requires_login(client):
    response = client.get(reverse("event_list"))

    assert response.status_code == 302
    assert response["Location"].startswith(reverse("login"))


def test_no_filter_lists_everything(logged_client, events):
    assert listed_ids(logged_client) == {e.pk for e in events.values()}


def test_filter_by_source(logged_client, events):
    web = events["http"].source

    assert listed_ids(logged_client, source=web.pk) == ids(events, "http")


def test_filter_by_ip(logged_client, events):
    assert listed_ids(logged_client, ip="198.51.100.23") == ids(events, "ssh_late")


def test_filter_by_ipv6_matches_the_canonical_form(logged_client, events):
    assert listed_ids(logged_client, ip="2001:0DB8:0:0:0:0:0:1") == ids(events, "v6")


def test_filter_by_event_type(logged_client, events):
    assert listed_ids(logged_client, event_type="ssh_accepted") == ids(events, "ssh_late")


def test_filter_by_username_contains_is_case_insensitive(logged_client, events):
    assert listed_ids(logged_client, username="carol") == ids(events, "v6")


def test_filter_by_time_range(logged_client, events):
    assert listed_ids(logged_client, start="2026-03-04T09:00", end="2026-03-04T12:00") == ids(
        events, "v6", "http"
    )
    assert listed_ids(logged_client, start="2026-03-04T12:00") == ids(events, "ssh_late")
    assert listed_ids(logged_client, end="2026-03-04T09:00") == ids(events, "ssh_early")


def test_filters_combine(logged_client, events):
    assert listed_ids(logged_client, event_type="ssh_failed_password", username="root") == ids(
        events, "ssh_early"
    )


def test_invalid_filter_shows_an_error_and_no_rows(logged_client, events):
    response = logged_client.get(reverse("event_list"), {"ip": "not-an-ip"})

    assert response.status_code == 200
    assert list(response.context["page"]) == []
    assert b"Enter a valid IPv4 or IPv6 address" in response.content


def test_pagination_keeps_the_filters(logged_client, source, settings):
    settings.EVENTS_PER_PAGE = 2
    for n in range(1, 6):
        make_event(source, n, username="root")

    page2 = logged_client.get(reverse("event_list"), {"username": "root", "page": 2})

    assert page2.context["page"].number == 2
    assert len(page2.context["page"]) == 2
    assert b"username=root&amp;page=3" in page2.content
    assert b"username=root&amp;page=1" in page2.content


def test_page_out_of_range_shows_the_last_page(logged_client, source, settings):
    settings.EVENTS_PER_PAGE = 2
    make_event(source, 1)

    response = logged_client.get(reverse("event_list"), {"page": 99})

    assert response.status_code == 200
    assert response.context["page"].number == 1


def test_list_query_count_does_not_grow_with_rows(
    logged_client, source, django_assert_max_num_queries
):
    for n in range(1, 31):
        make_event(source, n)

    # session + user + source choices + count + page + (no query per row thanks to select_related)
    with django_assert_max_num_queries(8):
        logged_client.get(reverse("event_list"))


def test_hostile_values_are_escaped(logged_client, source):
    payload = "<script>alert('x')</script>"
    event = make_event(
        source,
        1,
        username=payload,
        path='"><img src=x onerror=alert(1)>',
        user_agent="<b>ua</b>",
        raw_line=f"raw {payload}",
    )

    for url in (reverse("event_list"), reverse("event_detail", args=[event.pk])):
        body = logged_client.get(url).content.decode()
        assert "<script>alert" not in body
        assert "<img src=x" not in body
        assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in body


def test_hostile_source_name_is_escaped(logged_client, db):
    LogSource.objects.create(name="<script>x</script>", kind="ssh_auth", file="logs/z.log")

    body = logged_client.get(reverse("source_list")).content.decode()

    assert "<script>x</script>" not in body
    assert "&lt;script&gt;x&lt;/script&gt;" in body


def test_event_detail(logged_client, events):
    response = logged_client.get(reverse("event_detail", args=[events["ssh_late"].pk]))

    assert response.status_code == 200
    assert b"198.51.100.23" in response.content


def test_event_detail_404(logged_client, db):
    assert logged_client.get(reverse("event_detail", args=[999999])).status_code == 404


def test_source_list_and_detail(logged_client, source):
    assert logged_client.get(reverse("source_list")).status_code == 200
    detail = logged_client.get(reverse("source_detail", args=[source.pk]))
    assert detail.status_code == 200
    assert b"auth.log" in detail.content


def test_source_detail_auto_refreshes_while_parsing(logged_client, source):
    source.status = "parsing"
    source.save()

    body = logged_client.get(reverse("source_detail", args=[source.pk])).content

    assert b'http-equiv="refresh"' in body


def test_source_detail_shows_the_error_of_a_failed_source(logged_client, source):
    source.status = "failed"
    source.error_message = "ValueError: <b>bad</b>"
    source.save()

    body = logged_client.get(reverse("source_detail", args=[source.pk])).content.decode()

    assert "ValueError: &lt;b&gt;bad&lt;/b&gt;" in body


def test_login_and_logout_flow(client, user):
    page = client.get(reverse("login"))
    assert page.status_code == 200

    response = client.post(
        reverse("login"), {"username": "analyst", "password": "not-a-real-password"}
    )
    assert response.status_code == 302
    assert response["Location"] == reverse("source_list")

    assert client.post(reverse("logout")).status_code == 302
    assert client.get(reverse("source_list")).status_code == 302  # logged out again


def test_wrong_password_is_refused(client, user):
    response = client.post(reverse("login"), {"username": "analyst", "password": "wrong"})

    assert response.status_code == 200
    assert b"Please enter a correct username and password" in response.content
