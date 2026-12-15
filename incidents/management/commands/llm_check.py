"""Send a tiny test prompt to each enabled LLM provider and report the result."""

import sys

from django.core.management.base import BaseCommand, CommandError
from pydantic import BaseModel

from llm.base import LLMError
from llm.registry import PROVIDERS, get_client, get_enabled_clients


class Answer(BaseModel):
    answer: str


INSTRUCTIONS = "You answer questions about the data you are given, in the requested JSON format."
TEST_DATA = "Question: what is the capital of France? Put the city name in the answer field."


class Command(BaseCommand):
    help = "Check that each enabled LLM provider answers with schema-valid JSON."

    def add_arguments(self, parser) -> None:
        parser.add_argument("--provider", choices=PROVIDERS, help="Only check this provider.")

    def handle(self, *args, **options) -> None:
        if options["provider"]:
            try:
                clients = [get_client(options["provider"])]
            except ValueError as exc:
                raise CommandError(str(exc)) from exc
        else:
            clients = get_enabled_clients()

        failures = 0
        for client in clients:
            try:
                result = client.generate(INSTRUCTIONS, TEST_DATA, Answer)
            except LLMError as exc:
                failures += 1
                self.stdout.write(f"{client.name} model={client.model} FAILED: {exc}")
                continue
            self.stdout.write(
                f"{result.provider} model={result.model} latency_ms={result.latency_ms} "
                f"tokens_in={result.input_tokens} tokens_out={result.output_tokens} "
                f"schema_valid={result.schema_valid}"
            )
            if not result.schema_valid:
                failures += 1
                self.stdout.write(f"  validation error: {result.error}")
        if failures:
            sys.exit(1)  # non-zero exit code so scripts/CI notice
