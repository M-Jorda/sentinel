"""Run the benchmark: every case on one model, optionally rated by a judge model."""

from django.core.management.base import BaseCommand, CommandError

from evals.models import EvalCase, EvalRun
from evals.runner import create_run, default_judge, execute_run
from evals.tasks import run_eval
from llm.registry import PROVIDERS


class Command(BaseCommand):
    help = (
        "Benchmark one model on the EvalCases (one attempt each, no retry). "
        "Cloud providers only work if their API key is set."
    )

    def add_arguments(self, parser) -> None:
        parser.add_argument("--provider", required=True, choices=PROVIDERS)
        parser.add_argument("--model", default="", help="Default: the provider's model setting.")
        parser.add_argument("--judge-provider", choices=PROVIDERS, default="")
        parser.add_argument("--judge-model", default="")
        parser.add_argument(
            "--mode",
            choices=EvalRun.Mode.values,
            default=EvalRun.Mode.PIPELINE,
            help="pipeline: one call with all the facts; agent: the model uses tools first.",
        )
        parser.add_argument("--no-judge", action="store_true", help="Ignore EVAL_JUDGE_* defaults.")
        parser.add_argument("--cases", nargs="+", metavar="NAME", help="Only these case names.")
        parser.add_argument(
            "--queue", action="store_true", help="Send the run to the Celery worker and return."
        )

    def handle(self, *args, **options) -> None:
        judge_provider, judge_model = options["judge_provider"], options["judge_model"]
        if not (judge_provider or judge_model or options["no_judge"]):
            judge_provider, judge_model = default_judge()  # EVAL_JUDGE_* from the environment
        if options["no_judge"]:
            judge_provider = judge_model = ""

        case_ids = None
        if options["cases"]:
            cases = EvalCase.objects.filter(name__in=options["cases"])
            if cases.count() != len(set(options["cases"])):
                raise CommandError("Unknown case name(s). Run build_eval_cases first.")
            case_ids = list(cases.values_list("id", flat=True))
        elif not EvalCase.objects.exists():
            raise CommandError("No cases. Run `manage.py build_eval_cases` first.")

        try:
            run = create_run(
                options["provider"], options["model"], judge_provider, judge_model, options["mode"]
            )
        except ValueError as exc:  # unknown / disabled provider, or judge == tested model
            raise CommandError(str(exc)) from exc

        if options["queue"]:
            run_eval.delay(run.id, case_ids)
            self.stdout.write(f"run #{run.id} queued ({run.provider}/{run.model})")
            return

        run = execute_run(run, case_ids)
        self.stdout.write(f"run #{run.id} {run.status} ({run.provider}/{run.model}, {run.mode})")
        if run.error_message:
            raise CommandError(run.error_message)
        for name, value in run.aggregate.items():
            self.stdout.write(f"  {name}: {value}")
