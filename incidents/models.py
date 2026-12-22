"""Domain models for the incidents app: uploaded log sources, their events, and detections."""

import uuid

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone


def current_year() -> int:
    """Default for `LogSource.year`: the current UTC year (syslog lines carry no year).

    It is a module-level function, not a lambda, because Django migrations must be able to
    serialize the default by name.
    """
    return timezone.now().year


def log_upload_path(instance: "LogSource", filename: str) -> str:
    """Where an uploaded file is stored: a random name, never the name the user sent.

    A client-chosen filename can contain `../` or collide with another upload. `uuid4`
    is random, so neither can happen. The original name is kept in `LogSource.name`
    (for display only).
    """
    return f"logs/{uuid.uuid4().hex}.log"


class LogSource(models.Model):
    """One uploaded log file and the state of its processing."""

    class Kind(models.TextChoices):
        # TextChoices: (stored value, human label). Access with LogSource.Kind.SSH_AUTH.
        SSH_AUTH = "ssh_auth", "SSH auth.log"
        NGINX_ACCESS = "nginx_access", "nginx access log"

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        PARSING = "parsing", "Parsing"
        DONE = "done", "Done"
        FAILED = "failed", "Failed"

    name = models.CharField(max_length=100)
    kind = models.CharField(max_length=20, choices=Kind.choices)
    file = models.FileField(upload_to=log_upload_path)
    # Syslog timestamps ("Mar  4 10:15:32") have no year: the uploader provides it.
    year = models.PositiveSmallIntegerField(
        default=current_year,
        validators=[MinValueValidator(1970), MaxValueValidator(2100)],
        help_text="Year of the log lines (SSH logs have none). Ignored for nginx logs.",
    )
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    error_message = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    # Counts filled by the parsing task. Blank lines are not counted.
    total_lines = models.PositiveIntegerField(default=0)
    parsed_count = models.PositiveIntegerField(default=0)
    skipped_count = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"{self.name} ({self.get_kind_display()})"


class LogEvent(models.Model):
    """One parsed line of a log file."""

    class EventType(models.TextChoices):
        SSH_FAILED_PASSWORD = "ssh_failed_password", "SSH failed password"
        SSH_INVALID_USER = "ssh_invalid_user", "SSH invalid user"
        SSH_ACCEPTED = "ssh_accepted", "SSH accepted login"
        SSH_OTHER = "ssh_other", "SSH other"
        HTTP_REQUEST = "http_request", "HTTP request"

    # related_name="events" lets us write `source.events.all()`.
    source = models.ForeignKey(LogSource, on_delete=models.CASCADE, related_name="events")
    timestamp = models.DateTimeField()  # timezone-aware, stored in UTC
    # GenericIPAddressField accepts IPv4 and IPv6 and validates the text.
    source_ip = models.GenericIPAddressField()
    # Attacker-controlled: never trust it, always escape it when displayed.
    username = models.CharField(max_length=255, blank=True)
    event_type = models.CharField(max_length=20, choices=EventType.choices)
    # HTTP fields (empty / NULL for SSH events). Strings use "" rather than NULL
    # (Django convention: one way to say "no value").
    method = models.CharField(max_length=16, blank=True)
    path = models.CharField(max_length=2048, blank=True)
    status_code = models.PositiveSmallIntegerField(null=True, blank=True)
    user_agent = models.CharField(max_length=512, blank=True)
    raw_line = models.TextField()
    line_number = models.PositiveIntegerField()

    class Meta:
        ordering = ["timestamp", "id"]
        indexes = [
            # Detection and the IP filter look events up by IP and time.
            models.Index(fields=["source_ip", "timestamp"], name="event_ip_time_idx"),
        ]
        constraints = [
            # A given line of a given file produces at most one event. The index that
            # backs this constraint also serves "all events of a source" queries.
            models.UniqueConstraint(
                fields=["source", "line_number"], name="unique_event_line_per_source"
            ),
        ]

    def __str__(self) -> str:
        when = f"{self.timestamp:%Y-%m-%d %H:%M:%S}"
        return f"{self.get_event_type_display()} from {self.source_ip} at {when}"


class Detection(models.Model):
    """A suspicious pattern found in one source, linked to the events that prove it."""

    class Kind(models.TextChoices):
        SSH_BRUTE_FORCE = "ssh_brute_force", "SSH brute force"
        SSH_SUCCESS_AFTER_FAILURES = "ssh_success_after_failures", "SSH success after failures"
        HTTP_PATH_SCAN = "http_path_scan", "HTTP path scan"

    class Severity(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        CRITICAL = "critical", "Critical"

    source = models.ForeignKey(LogSource, on_delete=models.CASCADE, related_name="detections")
    kind = models.CharField(max_length=30, choices=Kind.choices)
    source_ip = models.GenericIPAddressField()
    window_start = models.DateTimeField()
    window_end = models.DateTimeField()
    # Always equals the number of linked events: the briefing verifier can rely on that.
    event_count = models.PositiveIntegerField()
    severity = models.CharField(max_length=10, choices=Severity.choices)
    # The events that triggered the detection. A plain ManyToManyField: Django creates the
    # join table itself (incidents_detection_events) and `detection.events.all()` works.
    events = models.ManyToManyField(LogEvent, related_name="detections")
    # Thresholds used and extra facts (e.g. {"threshold": 10, "window_seconds": 300}).
    details = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-window_start", "id"]
        indexes = [models.Index(fields=["source", "kind"], name="detection_source_kind_idx")]

    def __str__(self) -> str:
        return f"{self.get_kind_display()} from {self.source_ip}"


class Briefing(models.Model):
    """An LLM-written briefing of one detection, and whether it passed verification."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        VERIFIED = "verified", "Verified"
        REJECTED = "rejected", "Rejected"
        FAILED = "failed", "Failed"  # infrastructure problem (LLM unreachable...), not a verdict

    class Mode(models.TextChoices):
        PIPELINE = "pipeline", "Pipeline"  # one prompt with all the facts
        AGENT = "agent", "Agent"  # the model investigates with tools first

    detection = models.ForeignKey(Detection, on_delete=models.CASCADE, related_name="briefings")
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    mode = models.CharField(max_length=10, choices=Mode.choices, default=Mode.PIPELINE)
    provider = models.CharField(max_length=20)
    model = models.CharField(max_length=100, blank=True)  # filled when the client is built
    prompt_version = models.CharField(max_length=30)
    # The exact system prompt + data message of the first attempt (a retry's message is
    # stored on its BriefingAttempt).
    prompt = models.TextField(blank=True)
    # The validated output, ONLY when status is "verified". Never set for rejected briefings.
    final_output = models.JSONField(null=True, blank=True)
    error_message = models.TextField(blank=True)  # why it failed (status "failed")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"Briefing {self.pk} ({self.status}) of detection {self.detection_id}"


class BriefingAttempt(models.Model):
    """One call to the LLM for a briefing (at most 2: the first try and one retry)."""

    briefing = models.ForeignKey(Briefing, on_delete=models.CASCADE, related_name="attempts")
    number = models.PositiveSmallIntegerField()  # 1 or 2
    user_message = models.TextField()  # the delimited data block sent in this attempt
    raw_output = models.TextField()  # what the model answered, untrusted
    schema_valid = models.BooleanField()
    # List of dicts (VerificationError.to_dict()); a schema failure is stored as one error.
    verification_errors = models.JSONField(default=list)
    # Agent mode only: {"name", "args", "result"} for a tool-call turn, None for a final answer.
    tool_call = models.JSONField(null=True, blank=True)
    latency_ms = models.PositiveIntegerField(default=0)
    input_tokens = models.PositiveIntegerField(null=True, blank=True)
    output_tokens = models.PositiveIntegerField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["number"]
        constraints = [
            models.UniqueConstraint(fields=["briefing", "number"], name="unique_attempt_number")
        ]

    def __str__(self) -> str:
        return f"Attempt {self.number} of briefing {self.briefing_id}"
