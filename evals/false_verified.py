"""Measure how often the verifier lets a WRONG briefing through ("false verified").

The corpus (`SEMANTIC_CASES` in `evals/semantic_cases.py`) holds briefings that are
plausible (every cited fact exists) but wrong in meaning. Each one SHOULD be rejected, so
every case that comes back with no error is a false "verified".

Run it before and after you enable a semantic check to see the effect:
    false_verified_rate(cases, verify_briefing)
"""

from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class FalseVerifiedReport:
    total: int
    false_verified: int  # wrong briefings the verifier accepted
    missed: tuple[str, ...]  # labels of those cases, to know what to fix next

    @property
    def rate(self) -> float:
        """Share of wrong briefings accepted: 0.0 is perfect, 1.0 means no protection."""
        return self.false_verified / self.total if self.total else 0.0


def false_verified_rate(cases: list[tuple], verify: Callable) -> FalseVerifiedReport:
    """`cases` = [(label, briefing_output, detection), ...], all expected to be REJECTED.

    `verify` is `verify_briefing` (passed in so tests can use a fake one).
    """
    missed = tuple(label for label, output, detection in cases if not verify(output, detection))
    return FalseVerifiedReport(total=len(cases), false_verified=len(missed), missed=missed)
