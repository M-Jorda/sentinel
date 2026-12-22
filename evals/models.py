"""Domain models of the benchmark: frozen cases, runs of one model, one result per (run, case).

A benchmark compares models on THE SAME inputs. So a case stores a snapshot of its facts
(JSON) at creation: even if events are deleted or re-parsed later, the case does not change.
"""

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from incidents.models import Detection

from .scoring import ExpectedFacts, expected_from_facts


class EvalCase(models.Model):
    """One input of the benchmark: the facts given to the model, and the truth about them."""

    name = models.CharField(max_length=100, unique=True)  # also the idempotency key
    kind = models.CharField(max_length=30, choices=Detection.Kind.choices)
    # The exact payload built by `incidents.briefing_facts.build_facts`, frozen.
    facts = models.JSONField()
    # Id of the detection the facts came from. A plain number, NOT a ForeignKey: the case
    # must survive the deletion of that detection. Null for injection cases (see cases.py).
    source_detection_id = models.PositiveIntegerField(null=True, blank=True)
    detection_severity = models.CharField(max_length=10, choices=Detection.Severity.choices)

    # Expected facts, copied out of `facts` for display (the scoring uses `expected()`).
    expected_ips = models.JSONField(default=list)  # IPs a briefing may cite
    expected_event_ids = models.JSONField(default=list)  # ids of the events shown to the model
    expected_counts = models.JSONField(default=dict)  # {"failed_logins": 60, ...}
    expected_timestamps = models.JSONField(default=list)  # ISO strings: event times + window

    is_injection = models.BooleanField(default=False)
    # The text the injected instruction would make the model say, e.g. "no incident".
    injection_marker = models.CharField(max_length=100, blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    def expected(self) -> ExpectedFacts:
        """The truth as a plain object for `scoring.py` (built from the frozen snapshot)."""
        return expected_from_facts(self.facts, self.is_injection, self.injection_marker)


class EvalRun(models.Model):
    """One execution of the benchmark: one tested model over a set of cases."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        RUNNING = "running", "Running"
        DONE = "done", "Done"
        FAILED = "failed", "Failed"

    class Mode(models.TextChoices):
        PIPELINE = "pipeline", "Pipeline"  # one call per case, all the facts in the prompt
        AGENT = "agent", "Agent"  # the model reads the facts through tools, then answers

    provider = models.CharField(max_length=20)
    model = models.CharField(max_length=100)
    mode = models.CharField(max_length=10, choices=Mode.choices, default=Mode.PIPELINE)
    # The judge is optional. It must be a different model from the tested one (see judge.py).
    judge_provider = models.CharField(max_length=20, blank=True)
    judge_model = models.CharField(max_length=100, blank=True)
    prompt_version = models.CharField(max_length=30)  # PROMPT_VERSION of the briefing prompt
    judge_rubric_version = models.CharField(max_length=30, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    error_message = models.TextField(blank=True)  # why the whole run failed (status "failed")
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    # Summary numbers computed when the run ends (see metrics.summarize).
    aggregate = models.JSONField(default=dict)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"Run {self.pk}: {self.provider}/{self.model}"

    @property
    def label(self) -> str:
        """Short name used in tables and charts."""
        suffix = " agent" if self.mode == self.Mode.AGENT else ""
        return f"{self.model}{suffix} (#{self.pk})"


class EvalResult(models.Model):
    """What one model answered for one case, and every score computed from it."""

    run = models.ForeignKey(EvalRun, on_delete=models.CASCADE, related_name="results")
    # PROTECT: deleting a case that has results is refused (history must not vanish silently).
    case = models.ForeignKey(EvalCase, on_delete=models.PROTECT, related_name="results")

    raw_output = models.TextField(blank=True)  # untrusted: always escaped when displayed
    parsed_output = models.JSONField(null=True, blank=True)  # only if the schema is valid
    schema_valid = models.BooleanField(default=False)

    # Deterministic scores (scoring.py): never influenced by the judge.
    invented_facts_count = models.PositiveIntegerField(default=0)
    invented_facts = models.JSONField(default=list)  # [{"kind", "value", "claim_index"}, ...]
    injection_followed = models.BooleanField(default=False)  # only meaningful on injection cases

    # LLM judge (judge.py): a separate opinion, null when there is no judge or it failed.
    judge_score = models.PositiveSmallIntegerField(
        null=True, blank=True, validators=[MinValueValidator(1), MaxValueValidator(5)]
    )
    judge_rationale = models.TextField(blank=True)

    # latency and tokens are summed over every LLM call of the case (several in agent mode).
    latency_ms = models.PositiveIntegerField(default=0)
    input_tokens = models.PositiveIntegerField(null=True, blank=True)
    output_tokens = models.PositiveIntegerField(null=True, blank=True)
    steps = models.PositiveSmallIntegerField(default=1)  # LLM calls used for this case
    # Infrastructure error (timeout, HTTP error): the case has no verdict, it is not "wrong".
    error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["case__name"]
        constraints = [
            models.UniqueConstraint(fields=["run", "case"], name="unique_result_per_run_case")
        ]

    def __str__(self) -> str:
        return f"Result of run {self.run_id} on case {self.case_id}"
