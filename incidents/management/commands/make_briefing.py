"""Generate a briefing from the command line (manual tries with a real LLM)."""

from django.core.management.base import BaseCommand, CommandError

from incidents.briefing_pipeline import create_briefing, run_briefing
from incidents.models import Detection
from llm.registry import PROVIDERS, get_client


class Command(BaseCommand):
    help = "Generate and verify a briefing for one detection, synchronously."

    def add_arguments(self, parser) -> None:
        parser.add_argument("detection_id", type=int)
        parser.add_argument("--provider", choices=PROVIDERS, default="ollama")

    def handle(self, *args, **options) -> None:
        try:
            detection = Detection.objects.get(pk=options["detection_id"])
            client = get_client(options["provider"])
        except (Detection.DoesNotExist, ValueError) as exc:
            raise CommandError(str(exc)) from exc

        briefing = run_briefing(create_briefing(detection, client.name), client)
        self.stdout.write(f"briefing #{briefing.pk}: {briefing.status} (model {briefing.model})")
        if briefing.error_message:
            self.stdout.write(f"  error: {briefing.error_message}")
        for attempt in briefing.attempts.all():
            self.stdout.write(
                f"  attempt {attempt.number}: {len(attempt.verification_errors)} error(s)"
            )
            for error in attempt.verification_errors:
                self.stdout.write(f"    [{error['code']}] {error['message']} {error['value']!r}")
        if briefing.final_output:
            self.stdout.write(f"  summary: {briefing.final_output['summary']}")
