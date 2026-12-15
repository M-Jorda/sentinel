"""Create the benchmark cases from the sample logs already uploaded in the database."""

from django.core.management.base import BaseCommand

from evals.cases import build_cases


class Command(BaseCommand):
    help = (
        "Freeze the facts of the sample detections and injection samples as EvalCases. "
        "Upload and parse samples/auth.log and samples/access.log first. Safe to run twice."
    )

    def handle(self, *args, **options) -> None:
        created, skipped = build_cases()
        for case in created:
            kind = "injection" if case.is_injection else "real"
            self.stdout.write(f"created {case.name} ({kind}, {case.kind})")
        for message in skipped:
            self.stdout.write(f"skipped {message}")
        self.stdout.write(f"{len(created)} case(s) created, {len(skipped)} skipped")
