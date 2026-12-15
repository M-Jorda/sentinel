"""Log parsers, one per log kind. Each is a pure function module (no Django import).

`PARSERS` maps a `LogSource.kind` value to the function that parses a whole file.
Every parser has the same signature: `(lines, year) -> iterator of ParsedEvent | None`.
"""

from collections.abc import Callable, Iterable, Iterator

from .nginx import parse_nginx_file
from .ssh import parse_ssh_file
from .types import ParsedEvent

FileParser = Callable[[Iterable[str], int], Iterator[ParsedEvent | None]]

# Keys must equal the values of `LogSource.Kind`.
PARSERS: dict[str, FileParser] = {
    "ssh_auth": parse_ssh_file,
    "nginx_access": parse_nginx_file,
}
