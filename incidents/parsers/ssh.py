"""Parser for OpenSSH lines in a classic syslog `auth.log`.

Pure Python: no Django import. Example lines:

    Mar  4 03:12:36 web01 sshd[35337]: Invalid user admin from 203.0.113.5 port 3240
    Mar  4 03:12:36 web01 sshd[35337]: Failed password for root from 1.2.3.4 port 22 ssh2
    Mar  4 14:42:25 web01 sshd[1234]: Accepted password for bob from 198.51.100.23 port 5555 ssh2

Known limits (also in the README):
- Only the traditional syslog layout is understood (`Mar  4 03:12:36 host sshd[pid]: ...`),
  not the ISO 8601 layout of some rsyslog configurations.
- Syslog has no year and no time zone. The year is given by the caller and the clock is
  assumed to be UTC.
- A file may cross New Year (Dec -> Jan): `parse_ssh_file` then moves to year + 1.
  Lines must be in chronological order for that, and a file must not span more than a year.
"""

import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime

from .common import (
    IP_CANDIDATE,
    MAX_PARSE_LINE,
    MAX_RAW_LINE,
    MAX_USERNAME,
    clean_text,
    normalize_ip,
)
from .types import (
    SSH_ACCEPTED,
    SSH_FAILED_PASSWORD,
    SSH_INVALID_USER,
    SSH_OTHER,
    ParsedEvent,
)

# Month names are looked up in this dict instead of using strptime("%b"), because
# strptime depends on the system locale (a French machine would expect "mars").
MONTHS = {
    name: number
    for number, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}

# `re.compile` builds the regex once, at import time. `(?P<name>...)` gives a group a name.
# ` +` after the month accepts the double space syslog uses for single-digit days ("Mar  4").
_SYSLOG_LINE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) "
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) "
    r"(?P<host>\S+) (?P<process>[^\s\[:]+)(?:\[\d+\])?: (?P<message>.*)$"
)

# The username is matched with a GREEDY `.*`: usernames are attacker-controlled and may contain
# spaces or even look like " from 9.9.9.9 port 1". Greedy matching takes the LAST
# " from <ip> port <n>" of the line, which is the one sshd itself wrote.
_FAILED = re.compile(
    rf"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>.*) "
    rf"from (?P<ip>{IP_CANDIDATE}) port \d+"
)
_INVALID_USER = re.compile(
    rf"Invalid user (?P<user>.*) from (?P<ip>{IP_CANDIDATE})(?: port \d+)?\s*$"
)
_ACCEPTED = re.compile(
    rf"Accepted (?P<method>\S+) for (?P<user>.*) from (?P<ip>{IP_CANDIDATE}) port \d+"
)
# Everything else that still names a client address: "Connection closed by ...", etc.
# Lazy `.*?` here: the optional user name ends at the first " <ip> port <n>".
_OTHER = re.compile(
    r"(?:Connection closed by|Connection reset by|Disconnected from|Received disconnect from|"
    r"Unable to negotiate with|Did not receive identification string from) "
    rf"(?:(?:authenticating |invalid )?user (?P<user>.*?) )?(?P<ip>{IP_CANDIDATE}) port \d+"
)

# Password-like failures count as "failed password". Other methods (publickey, none) are noise.
PASSWORD_FAILURE_METHODS = {"password", "keyboard-interactive/pam"}
SSHD_PROCESS_NAMES = {"sshd", "sshd-session"}


def _classify(message: str) -> tuple[str, str, str] | None:
    """Return (event_type, username, ip_text) for an sshd message, or None if no match."""
    if m := _FAILED.match(message):  # `:=` assigns and tests in one expression (walrus)
        if m["method"] in PASSWORD_FAILURE_METHODS:
            return SSH_FAILED_PASSWORD, m["user"], m["ip"]
        return SSH_OTHER, m["user"], m["ip"]
    if m := _INVALID_USER.match(message):
        return SSH_INVALID_USER, m["user"], m["ip"]
    if m := _ACCEPTED.match(message):
        return SSH_ACCEPTED, m["user"], m["ip"]
    if m := _OTHER.match(message):
        return SSH_OTHER, m["user"] or "", m["ip"]
    return None


def parse_ssh_line(line: str, line_number: int, year: int) -> ParsedEvent | None:
    """Parse one auth.log line. Return None if the line is not an sshd event we understand.

    Never raises on bad input: unknown lines, impossible dates (Feb 30), invalid IPs and
    oversized lines all give None, and the caller counts them as "skipped".
    """
    line = line.rstrip("\r\n")
    if len(line) > MAX_PARSE_LINE:
        return None

    header = _SYSLOG_LINE.match(line)
    if header is None or header["process"] not in SSHD_PROCESS_NAMES:
        return None

    month = MONTHS.get(header["month"])
    if month is None:
        return None
    try:
        # int() on the regex digits cannot fail; datetime() raises ValueError for
        # impossible dates such as Feb 30, or Feb 29 in a non-leap year.
        timestamp = datetime(
            year,
            month,
            int(header["day"]),
            int(header["hour"]),
            int(header["minute"]),
            int(header["second"]),
            tzinfo=UTC,
        )
    except ValueError:
        return None

    classified = _classify(header["message"])
    if classified is None:
        return None
    event_type, username, ip_text = classified
    source_ip = normalize_ip(ip_text)
    if source_ip is None:
        return None

    return ParsedEvent(
        line_number=line_number,
        timestamp=timestamp,
        source_ip=source_ip,
        event_type=event_type,
        raw_line=clean_text(line, MAX_RAW_LINE),
        username=clean_text(username, MAX_USERNAME),
    )


def parse_ssh_file(lines: Iterable[str], year: int) -> Iterator[ParsedEvent | None]:
    """Parse a whole file, one result per non-blank line: an event, or None if skipped.

    This is a generator (`yield`): lines are processed one at a time, so a 20 MB file is
    never held in memory. `lines` can be any iterable of str (a list in tests, a file object
    in production). Line numbers start at 1 and count blank lines too.

    If the month goes from December to January, the year is increased by one.
    """
    last_month = 0
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        event = parse_ssh_line(line, line_number, year)
        if event is not None and last_month == 12 and event.timestamp.month == 1:
            year += 1  # New Year happened between the previous line and this one
            event = parse_ssh_line(line, line_number, year)
        if event is not None:
            last_month = event.timestamp.month
        yield event
