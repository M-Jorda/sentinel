"""Views of the incidents app: upload, sources, events, detections.

Every view requires a login (`@login_required` redirects to settings.LOGIN_URL).
Templates escape everything by default; nothing here is marked safe.
"""

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Count, QuerySet
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST
from kombu.exceptions import OperationalError

from .agent.prompt import AGENT_PROMPT_VERSION
from .briefing_prompt import PROMPT_VERSION
from .forms import BriefingForm, DetectionFilterForm, EventFilterForm, UploadForm
from .models import Briefing, Detection, LogEvent, LogSource
from .tasks import generate_briefing, parse_log_source

# Events shown on a detection page (a brute force can link thousands of events).
DETECTION_EVENTS_SHOWN = 200
BRIEFINGS_SHOWN = 10
# Allowed overhead (form fields, multipart boundaries) on top of the maximum file size.
UPLOAD_OVERHEAD_BYTES = 64 * 1024


def _declared_size(request: HttpRequest) -> int:
    """The request size announced by the client (header Content-Length), 0 if absent/invalid."""
    try:
        return int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        return 0


@login_required
def source_list(request: HttpRequest) -> HttpResponse:
    """Home page: every uploaded source with its status and number of detections."""
    # annotate() adds a computed column to each row: here, COUNT of related detections.
    # It is done in SQL (one query) instead of one count query per source.
    sources = LogSource.objects.annotate(detection_count=Count("detections"))
    return render(request, "incidents/source_list.html", {"sources": sources})


@login_required
def upload(request: HttpRequest) -> HttpResponse:
    """Show the upload form; on a valid POST, save the file and queue its parsing."""
    if request.method == "POST":
        # Refuse an oversized request BEFORE Django reads and stores it.
        if _declared_size(request) > settings.MAX_UPLOAD_BYTES + UPLOAD_OVERHEAD_BYTES:
            messages.error(request, f"Upload too large (maximum {settings.MAX_UPLOAD_MB} MB).")
            return render(request, "incidents/upload.html", {"form": UploadForm()}, status=413)

        form = UploadForm(request.POST, request.FILES)
        if form.is_valid():
            source = form.save()  # the row is committed here (no ATOMIC_REQUESTS)
            try:
                parse_log_source.delay(source.id)  # queued in Redis, run by the worker
            except OperationalError:
                # Redis/broker unreachable: tell the user instead of showing a 500 page.
                source.status = LogSource.Status.FAILED
                source.error_message = "Could not queue the parsing job (broker unreachable)."
                source.save(update_fields=["status", "error_message"])
            else:
                messages.success(request, "File uploaded. Parsing started.")
            return redirect("source_detail", pk=source.pk)
    else:
        form = UploadForm()
    return render(request, "incidents/upload.html", {"form": form})


@login_required
def source_detail(request: HttpRequest, pk: int) -> HttpResponse:
    """One source: status, counts, error message and its detections."""
    source = get_object_or_404(LogSource, pk=pk)
    detections = source.detections.all()
    return render(
        request, "incidents/source_detail.html", {"source": source, "detections": detections}
    )


def _filtered_events(form: EventFilterForm) -> QuerySet[LogEvent]:
    """Build the events queryset from a validated filter form.

    QuerySets are lazy: each `.filter()` only adds a condition; the SQL runs once, when
    the result is first used (here, by the paginator).
    """
    events = LogEvent.objects.select_related("source")  # one JOIN instead of N queries
    if not form.is_valid():
        return events.none()
    data = form.cleaned_data
    if data["source"]:
        events = events.filter(source=data["source"])
    if data["ip"]:
        events = events.filter(source_ip=data["ip"])
    if data["event_type"]:
        events = events.filter(event_type=data["event_type"])
    if data["username"]:
        events = events.filter(username__icontains=data["username"])
    if data["start"]:
        events = events.filter(timestamp__gte=data["start"])
    if data["end"]:
        events = events.filter(timestamp__lte=data["end"])
    return events


def _page_context(request: HttpRequest, queryset: QuerySet) -> dict:
    """Paginate a queryset and keep the active filters in the page links."""
    page = Paginator(queryset, settings.EVENTS_PER_PAGE).get_page(request.GET.get("page"))
    params = request.GET.copy()  # a mutable copy of the query string
    params.pop("page", None)
    return {"page": page, "querystring": params.urlencode()}


@login_required
def event_list(request: HttpRequest) -> HttpResponse:
    """Filterable, paginated list of events."""
    form = EventFilterForm(request.GET)  # bound to GET: filters live in the URL (shareable)
    context = {"form": form, **_page_context(request, _filtered_events(form))}
    return render(request, "incidents/event_list.html", context)


@login_required
def event_detail(request: HttpRequest, pk: int) -> HttpResponse:
    """One event with its raw line and the detections it belongs to."""
    event = get_object_or_404(LogEvent.objects.select_related("source"), pk=pk)
    return render(
        request,
        "incidents/event_detail.html",
        {"event": event, "detections": event.detections.all()},
    )


@login_required
def detection_list(request: HttpRequest) -> HttpResponse:
    """Filterable, paginated list of detections (by kind, severity, IP, source)."""
    form = DetectionFilterForm(request.GET)
    detections = Detection.objects.select_related("source")
    if form.is_valid():
        data = form.cleaned_data
        for field in ("source", "kind", "severity"):
            if data[field]:
                detections = detections.filter(**{field: data[field]})
        if data["ip"]:
            detections = detections.filter(source_ip=data["ip"])
    else:
        detections = detections.none()
    context = {"form": form, **_page_context(request, detections)}
    return render(request, "incidents/detection_list.html", context)


@login_required
def detection_detail(request: HttpRequest, pk: int) -> HttpResponse:
    """One detection with the events that triggered it."""
    detection = get_object_or_404(Detection.objects.select_related("source"), pk=pk)
    events = detection.events.all()  # ordered by timestamp (Meta.ordering)
    context = {
        "detection": detection,
        "events": events[:DETECTION_EVENTS_SHOWN],  # SQL LIMIT
        "events_total": detection.event_count,
        "events_shown_max": DETECTION_EVENTS_SHOWN,
        "briefing_form": BriefingForm(),
        "briefings": detection.briefings.all()[:BRIEFINGS_SHOWN],
    }
    return render(request, "incidents/detection_detail.html", context)


@login_required
@require_POST  # a GET must never start an LLM call: only the CSRF-protected form POST does
def briefing_create(request: HttpRequest, pk: int) -> HttpResponse:
    """Create a pending briefing for a detection and queue its generation."""
    detection = get_object_or_404(Detection, pk=pk)
    form = BriefingForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose an enabled LLM provider.")
        return redirect("detection_detail", pk=pk)

    provider = form.cleaned_data["provider"]
    mode = form.cleaned_data["mode"] or Briefing.Mode.PIPELINE
    briefing = Briefing.objects.create(
        detection=detection,
        provider=provider,
        mode=mode,
        prompt_version=AGENT_PROMPT_VERSION if mode == Briefing.Mode.AGENT else PROMPT_VERSION,
    )
    try:
        generate_briefing.delay(detection.pk, provider, briefing.pk, mode)
    except OperationalError:  # broker unreachable
        briefing.status = Briefing.Status.FAILED
        briefing.error_message = "Could not queue the briefing job (broker unreachable)."
        briefing.save(update_fields=["status", "error_message"])
    return redirect("briefing_detail", pk=briefing.pk)


@login_required
def briefing_list(request: HttpRequest) -> HttpResponse:
    """All briefings, newest first, with their status."""
    briefings = Briefing.objects.select_related("detection")
    return render(request, "incidents/briefing_list.html", _page_context(request, briefings))


@login_required
def briefing_detail(request: HttpRequest, pk: int) -> HttpResponse:
    """One briefing. Claims are shown as facts ONLY when the briefing is verified."""
    briefing = get_object_or_404(Briefing.objects.select_related("detection"), pk=pk)
    attempts = briefing.attempts.all()
    return render(
        request, "incidents/briefing_detail.html", {"briefing": briefing, "attempts": attempts}
    )
