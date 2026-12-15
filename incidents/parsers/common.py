"""Small helpers shared by the SSH and nginx parsers."""

import ipaddress

# A stored raw line is cut after this many characters (the full file is still on disk).
MAX_RAW_LINE = 2000
# Lines longer than this are not parsed at all (returned as "skipped").
# Real sshd/nginx lines are far shorter; refusing huge lines keeps regex work bounded
# when the file is hostile.
MAX_PARSE_LINE = 8192
# Field caps, equal to the `max_length` of the matching model fields.
MAX_USERNAME = 255
MAX_METHOD = 16
MAX_PATH = 2048
MAX_USER_AGENT = 512

# Regex fragment for an IPv4/IPv6 address candidate. The upper bound (45 = longest IPv6 text)
# keeps regex matching linear even on adversarial input; real validation is `normalize_ip`.
IP_CANDIDATE = r"[0-9A-Fa-f:.]{2,45}"


def clean_text(text: str, max_length: int) -> str:
    """Make attacker-controlled text safe to store, and cut it to `max_length`.

    PostgreSQL refuses the NUL character (\\x00) in text columns: one hostile username
    would otherwise make the whole upload fail. We replace it with U+FFFD, the standard
    "replacement character".
    """
    return text.replace("\x00", "�")[:max_length]


def normalize_ip(candidate: str) -> str | None:
    """Return the canonical form of an IP address, or None if it is not a valid IP.

    `ipaddress.ip_address` raises ValueError on garbage, so the check is just try/except.
    "2001:DB8:0:0::1" and "2001:db8::1" both become "2001:db8::1".
    """
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None
