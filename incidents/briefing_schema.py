"""Schema of what the LLM must return for a briefing (validated with pydantic v2).

The limits below keep the output bounded: a model (or an attacker steering it) cannot make
us store or verify a gigantic answer. The verifier re-checks the same limits, so it stays
safe even if someone builds a `BriefingOutput` without validation (`model_construct`).
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

MAX_SUMMARY_CHARS = 1000
MAX_CLAIM_TEXT_CHARS = 500
MAX_CLAIMS = 20
MAX_EVENT_IDS_PER_CLAIM = 50
MAX_IPS_PER_CLAIM = 10
MAX_COUNTS_PER_CLAIM = 10
MAX_TIMESTAMPS_PER_CLAIM = 10
MAX_COUNT_KIND_CHARS = 50
MAX_IP_CHARS = 45  # the longest textual IPv6 address

# strict=True: no silent conversions ("5" is not accepted for an int, 1 is not accepted for
# a str). extra="forbid": unknown fields are an error instead of being silently dropped.
STRICT = ConfigDict(strict=True, extra="forbid")


class CountClaim(BaseModel):
    """A statement like: the number of <kind> is <value>.

    `kind` is a free string on purpose: an unknown kind must reach the verifier, which
    reports it, instead of failing inside pydantic.
    """

    model_config = STRICT

    kind: str = Field(max_length=MAX_COUNT_KIND_CHARS)
    value: int = Field(ge=0, le=1_000_000_000)


class Claim(BaseModel):
    """One statement of the briefing, with the facts it relies on (all verifiable)."""

    model_config = STRICT

    text: str = Field(max_length=MAX_CLAIM_TEXT_CHARS)
    # default_factory=list gives every instance its own empty list.
    event_ids: list[int] = Field(default_factory=list, max_length=MAX_EVENT_IDS_PER_CLAIM)
    ips: list[str] = Field(default_factory=list, max_length=MAX_IPS_PER_CLAIM)
    counts: list[CountClaim] = Field(default_factory=list, max_length=MAX_COUNTS_PER_CLAIM)
    # `datetime` (not AwareDatetime) so that a naive value reaches the verifier and is
    # reported with a precise error code.
    timestamps: list[datetime] = Field(default_factory=list, max_length=MAX_TIMESTAMPS_PER_CLAIM)


class BriefingOutput(BaseModel):
    """The whole answer of the model."""

    model_config = STRICT

    summary: str = Field(max_length=MAX_SUMMARY_CHARS)
    severity: Literal["low", "medium", "high", "critical"]
    claims: list[Claim] = Field(max_length=MAX_CLAIMS)
