"""Plain data types shared by the log parsers (no Django import: parsers stay pure)."""

from dataclasses import dataclass
from datetime import datetime

# Event types. The strings are the values stored in `LogEvent.event_type`.
SSH_FAILED_PASSWORD = "ssh_failed_password"  # nosec B105 - an event name, not a password
SSH_INVALID_USER = "ssh_invalid_user"
SSH_ACCEPTED = "ssh_accepted"
SSH_OTHER = "ssh_other"
HTTP_REQUEST = "http_request"


# A dataclass generates __init__, __repr__ and __eq__ from the annotated fields.
# `frozen=True` makes instances read-only: a parsed event cannot be changed by accident.
@dataclass(frozen=True)
class ParsedEvent:
    """One log line, understood. This is what a parser returns (before it is saved)."""

    line_number: int  # 1-based position in the file (blank lines count)
    timestamp: datetime  # always timezone-aware, always UTC
    source_ip: str  # canonical text form (IPv6 is compressed and lower-case)
    event_type: str  # one of the constants above
    raw_line: str  # the original line, control characters cleaned, length capped
    username: str = ""
    method: str = ""
    path: str = ""
    status_code: int | None = None
    user_agent: str = ""
