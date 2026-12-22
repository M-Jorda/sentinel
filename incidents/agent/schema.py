"""What the model returns at each turn of the investigation: a tool call OR a final briefing.

One flat model with a validator, rather than a pydantic discriminated union: the JSON Schema
it produces is simple, which small local models follow more reliably than `oneOf`.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from incidents.briefing_schema import BriefingOutput

MAX_TOOL_NAME_CHARS = 50
MAX_TOOL_ARGS = 5
MAX_ARG_VALUE_CHARS = 200


class FinalAnswer(BaseModel):
    """The only answer allowed on the LAST call: the model can no longer ask for a tool.

    Small models tend to keep calling tools. On the last step of the budget the JSON Schema
    sent to the model contains this class instead of `AgentAction`, so "tool" is not offered.
    """

    model_config = ConfigDict(extra="forbid")

    action: Literal["final"]
    briefing: BriefingOutput


class AgentAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["tool", "final"]
    name: str | None = Field(default=None, max_length=MAX_TOOL_NAME_CHARS)  # tool name
    args: dict[str, str | int | None] | None = Field(default=None, max_length=MAX_TOOL_ARGS)
    briefing: BriefingOutput | None = None  # the final answer, same schema as the pipeline's

    @field_validator("args")
    @classmethod
    def _small_arg_values(cls, args):
        # Flat values only (no nesting) and bounded: the args are stored and echoed back.
        if args and any(isinstance(v, str) and len(v) > MAX_ARG_VALUE_CHARS for v in args.values()):
            raise ValueError(f"argument values are limited to {MAX_ARG_VALUE_CHARS} characters")
        return args

    @model_validator(mode="after")
    def _fields_match_action(self) -> "AgentAction":
        # mode="after": runs once every field is valid; it checks the fields TOGETHER.
        if self.action == "tool":
            if not self.name or self.briefing is not None:
                raise ValueError('action "tool" needs "name" and must not have "briefing"')
        elif self.briefing is None or self.name is not None or self.args is not None:
            raise ValueError('action "final" needs "briefing" and nothing else')
        return self
