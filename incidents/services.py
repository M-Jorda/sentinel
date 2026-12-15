"""Database layer: glue between the pure parsers/rules and the Django models.

The Celery tasks in `tasks.py` are thin wrappers around these two functions, which makes
them easy to call (and test) directly.
"""

from dataclasses import asdict

from django.conf import settings
from django.db import transaction

from .detection import (
    EVENT_ACCEPTED,
    EVENT_FAILED_PASSWORD,
    EVENT_HTTP,
    DetectionConfig,
    EventRecord,
    detect,
)
from .models import Detection, LogEvent, LogSource
from .parsers import PARSERS


def parse_source(source: LogSource) -> None:
    """Read the uploaded file, parse every line and store the events.

    Everything happens in ONE transaction (`transaction.atomic`): if anything fails halfway,
    the database rolls back and no half-parsed events remain. The caller catches the exception
    and marks the source as failed. Calling it twice is safe: old events are deleted first.
    """
    parse_file = PARSERS[source.kind]
    total_lines = parsed = skipped = 0

    with transaction.atomic():
        source.events.all().delete()
        batch: list[LogEvent] = []

        with source.file.open("rb") as handle:
            # Iterating a file yields one line at a time (as bytes), so memory stays flat.
            # errors="replace" turns invalid UTF-8 bytes into U+FFFD instead of raising.
            # This is a generator expression: like a list comprehension, but lazy.
            lines = (raw.decode("utf-8", errors="replace") for raw in handle)

            for result in parse_file(lines, source.year):
                total_lines += 1
                if result is None:
                    skipped += 1
                    continue
                parsed += 1
                # asdict() turns the ParsedEvent dataclass into {field: value}. Its field
                # names are the same as the LogEvent model fields, so `**` can unpack it.
                batch.append(LogEvent(source_id=source.id, **asdict(result)))
                if len(batch) >= settings.PARSE_BATCH_SIZE:
                    # bulk_create = one INSERT for many rows (far faster than .save() in a loop).
                    LogEvent.objects.bulk_create(batch)
                    batch.clear()

        LogEvent.objects.bulk_create(batch)  # the last, smaller batch (no-op if empty)

        source.total_lines = total_lines
        source.parsed_count = parsed
        source.skipped_count = skipped
        source.status = LogSource.Status.DONE
        source.error_message = ""
        # update_fields: write only these columns instead of the whole row.
        source.save(
            update_fields=[
                "total_lines",
                "parsed_count",
                "skipped_count",
                "status",
                "error_message",
            ]
        )


def detect_source(source: LogSource, config: DetectionConfig | None = None) -> int:
    """Run the detection rules on one source and store the results. Returns how many.

    Idempotent: the previous detections of this source are deleted and recreated in one
    transaction, so running it twice never creates duplicates (and never leaves the source
    with no detections if something fails in the middle).
    """
    with transaction.atomic():
        source.detections.all().delete()  # also removes the rows linking them to events

        # Only load the columns and event types the rules use. `.values()` returns plain
        # dicts (no model instances), `.order_by()` removes the default ordering (the rules
        # sort themselves), `.iterator()` streams rows instead of caching them all.
        rows = (
            source.events.filter(event_type__in=[EVENT_FAILED_PASSWORD, EVENT_ACCEPTED, EVENT_HTTP])
            .order_by()
            .values("id", "timestamp", "source_ip", "event_type", "username", "path", "status_code")
            .iterator()
        )
        records = [EventRecord(**row) for row in rows]
        results = detect(records, config)

        # On PostgreSQL, bulk_create sets the primary key of the created objects.
        detections = Detection.objects.bulk_create(
            [
                Detection(
                    source=source,
                    kind=result.kind,
                    source_ip=result.source_ip,
                    window_start=result.window_start,
                    window_end=result.window_end,
                    event_count=result.event_count,
                    severity=result.severity,
                    details=result.details,
                )
                for result in results
            ]
        )

        # Detection.events is a ManyToManyField: Django keeps the links in a hidden table
        # ("through" model) with one row per (detection, event). We fill it in one query.
        Link = Detection.events.through  # noqa: N806 - it is a class
        Link.objects.bulk_create(
            [
                Link(detection_id=detection.id, logevent_id=event_id)
                for detection, result in zip(detections, results, strict=True)
                for event_id in result.event_ids
            ]
        )
    return len(detections)
