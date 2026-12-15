"""Parser for the nginx "combined" access log format. Pure Python: no Django import.

    $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
    "$http_referer" "$http_user_agent"

Example:
    203.0.113.77 - - [04/Mar/2026:09:05:43 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5.0"

nginx writes a `"` inside a quoted field as `\\x22` and a backslash as `\\x5C`, and some other
servers write `\\"`. Both are accepted: a quoted field is "anything except a quote, or a
backslash followed by any character". Escapes are kept as they are in the log (not decoded).
"""

import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta, timezone

from .common import (
    MAX_METHOD,
    MAX_PARSE_LINE,
    MAX_PATH,
    MAX_RAW_LINE,
    MAX_USER_AGENT,
    clean_text,
    normalize_ip,
)
from .ssh import MONTHS
from .types import HTTP_REQUEST, ParsedEvent

# One quoted field. `(?:[^"\\]|\\.)*` is unambiguous (every character matches exactly one
# alternative), so matching stays fast even on hostile input.
_QUOTED = r'(?:[^"\\]|\\.)*'

_COMBINED = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ "
    r"\[(?P<day>\d{1,2})/(?P<month>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) (?P<tz>[+-]\d{4})\] "
    rf'"(?P<request>{_QUOTED})" (?P<status>\d{{3}}|-) (?:\d+|-)'
    # Referer and user agent are optional so that the older "common" format also parses.
    rf'(?: "{_QUOTED}" "(?P<user_agent>{_QUOTED})")?\s*$'
)


def _split_request(request: str) -> tuple[str, str]:
    """Split `GET /path HTTP/1.1` into (method, path).

    Garbage requests (a TLS handshake sent to the HTTP port, `-`, binary noise) have no
    method: we return ("", text) so the event is kept without pretending it is valid HTTP.
    """
    if request == "-":
        return "", ""
    parts = request.split(" ")
    if len(parts) >= 2 and parts[0].isalpha() and parts[0].isupper():
        # Drop the trailing "HTTP/1.1" when present; the path may (wrongly) hold spaces.
        if len(parts) >= 3 and parts[-1].startswith("HTTP/"):
            return parts[0], " ".join(parts[1:-1])
        return parts[0], " ".join(parts[1:])
    return "", request


def parse_nginx_line(line: str, line_number: int, year: int | None = None) -> ParsedEvent | None:
    """Parse one access.log line. Return None if it is not a valid combined-format line.

    `year` is unused (nginx timestamps contain the year); it exists so that both parsers
    have the same signature and can be called the same way.
    """
    line = line.rstrip("\r\n")
    if len(line) > MAX_PARSE_LINE:
        return None
    m = _COMBINED.match(line)
    if m is None:
        return None

    source_ip = normalize_ip(m["ip"])
    month = MONTHS.get(m["month"].capitalize())
    if source_ip is None or month is None:
        return None

    # "+0200" -> a fixed offset of 2 hours. Sign, then hours, then minutes.
    sign = -1 if m["tz"][0] == "-" else 1
    offset = sign * timedelta(hours=int(m["tz"][1:3]), minutes=int(m["tz"][3:5]))
    try:
        local = datetime(
            int(m["year"]),
            month,
            int(m["day"]),
            int(m["hour"]),
            int(m["minute"]),
            int(m["second"]),
            tzinfo=timezone(offset),  # raises ValueError if the offset is 24 h or more
        )
    except ValueError:
        return None

    method, path = _split_request(m["request"])
    user_agent = m["user_agent"] or ""
    status = None if m["status"] == "-" else int(m["status"])

    return ParsedEvent(
        line_number=line_number,
        timestamp=local.astimezone(UTC),  # store everything in UTC
        source_ip=source_ip,
        event_type=HTTP_REQUEST,
        raw_line=clean_text(line, MAX_RAW_LINE),
        method=clean_text(method, MAX_METHOD),
        path=clean_text(path, MAX_PATH),
        status_code=status,
        user_agent="" if user_agent == "-" else clean_text(user_agent, MAX_USER_AGENT),
    )


def parse_nginx_file(lines: Iterable[str], year: int | None = None) -> Iterator[ParsedEvent | None]:
    """Parse a whole file: one result per non-blank line (an event, or None if skipped)."""
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        yield parse_nginx_line(line, line_number, year)
