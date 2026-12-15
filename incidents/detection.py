"""Detection rules: pure, deterministic functions over plain dataclasses (no Django import).

Three rules, each reports AT MOST ONE detection per (IP, kind):

1. ssh_brute_force            >= N failed SSH passwords from one IP within a time window.
2. ssh_success_after_failures an Accepted login from an IP that had >= N failures just before.
3. http_path_scan             >= N distinct paths, or >= M "404" answers, from one IP in a window.

Boundary rule (the same everywhere): windows are INCLUSIVE. Events at 12:00:00 and 12:05:00
are "within 5 minutes"; 12:00:00 and 12:05:01 are not. Thresholds are ">=": N events trigger,
N-1 do not.

The database layer lives in `incidents/services.py`; this file never touches the database,
so every rule can be tested with a list of hand-made events.
"""

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

# Plain strings (not the Django enums) so that this module has no Django dependency.
# They are equal to the values of `LogEvent.EventType` and `Detection.Kind` / `Severity`.
EVENT_FAILED_PASSWORD = "ssh_failed_password"  # nosec B105 - an event name, not a password
EVENT_ACCEPTED = "ssh_accepted"
EVENT_HTTP = "http_request"

KIND_BRUTE_FORCE = "ssh_brute_force"
KIND_SUCCESS_AFTER_FAILURES = "ssh_success_after_failures"
KIND_PATH_SCAN = "http_path_scan"

SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"


@dataclass(frozen=True)
class DetectionConfig:
    """All thresholds in one place. The defaults are the values of the project plan."""

    brute_force_failures: int = 10
    brute_force_window: timedelta = timedelta(minutes=5)
    success_min_failures: int = 5
    success_window: timedelta = timedelta(minutes=10)
    scan_distinct_paths: int = 20
    scan_not_found: int = 15
    scan_window: timedelta = timedelta(minutes=5)

    def __post_init__(self) -> None:
        """Reject nonsense values early (a threshold of 0 would detect everything)."""
        for name in ("brute_force_failures", "success_min_failures", "scan_distinct_paths"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")
        if self.scan_not_found < 1:
            raise ValueError("scan_not_found must be >= 1")
        for name in ("brute_force_window", "success_window", "scan_window"):
            if getattr(self, name) < timedelta(0):
                raise ValueError(f"{name} must not be negative")


@dataclass(frozen=True)
class EventRecord:
    """The few fields of an event that the rules need. Built from `LogEvent.objects.values()`."""

    id: int
    timestamp: datetime
    source_ip: str
    event_type: str
    username: str = ""
    path: str = ""
    status_code: int | None = None


@dataclass(frozen=True)
class DetectionResult:
    """What a rule found: enough to create a `Detection` row and link its events."""

    kind: str
    source_ip: str
    window_start: datetime
    window_end: datetime
    event_ids: tuple[int, ...]  # the events that prove it; event_count is their number
    severity: str
    # `field(default_factory=dict)`: each instance gets its own dict (see generate_logs.py).
    details: dict = field(default_factory=dict)

    @property
    def event_count(self) -> int:
        return len(self.event_ids)


# --- Helpers --------------------------------------------------------------------------


def _sort_key(event: EventRecord) -> tuple[datetime, int]:
    """Order by time, then by id, so events with the same timestamp have a stable order."""
    return (event.timestamp, event.id)


def _group_by_ip(events: list[EventRecord]) -> dict[str, list[EventRecord]]:
    """Group events by IP, each group sorted by time. Input order does not matter."""
    groups: dict[str, list[EventRecord]] = defaultdict(list)  # missing key -> new empty list
    for event in sorted(events, key=_sort_key):
        groups[event.source_ip].append(event)
    return groups


def best_window(times: list[datetime], window: timedelta) -> tuple[int, int]:
    """Find the densest window in a SORTED list of timestamps (two-pointer technique).

    Returns (start, stop) such that `times[start:stop]` is the largest group of timestamps
    spanning at most `window` (inclusive). On a tie the earliest group wins.
    Empty input returns (0, 0).

    How it works: `right` moves forward one event at a time; `left` follows behind and
    moves forward while the group is too wide. Each index moves forward only, so the cost
    is O(n), not O(n^2).
    """
    best_start = best_stop = left = 0
    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1
        if right + 1 - left > best_stop - best_start:  # strictly greater: earliest wins ties
            best_start, best_stop = left, right + 1
    return best_start, best_stop


def severity_for(ratio: float) -> str:
    """Severity from `observed count / threshold`: below 2x low, 2x-5x medium, 5x+ high."""
    if ratio >= 5:
        return SEVERITY_HIGH
    if ratio >= 2:
        return SEVERITY_MEDIUM
    return SEVERITY_LOW


def _seconds(delta: timedelta) -> int:
    return int(delta.total_seconds())


# --- Rule 1: brute force --------------------------------------------------------------


def detect_brute_force(events: list[EventRecord], config: DetectionConfig) -> list[DetectionResult]:
    """>= `brute_force_failures` failed passwords from one IP within `brute_force_window`."""
    failures = [e for e in events if e.event_type == EVENT_FAILED_PASSWORD]
    results = []
    for ip, ip_events in _group_by_ip(failures).items():
        start, stop = best_window([e.timestamp for e in ip_events], config.brute_force_window)
        in_window = ip_events[start:stop]
        if len(in_window) < config.brute_force_failures:
            continue
        results.append(
            DetectionResult(
                kind=KIND_BRUTE_FORCE,
                source_ip=ip,
                window_start=in_window[0].timestamp,
                window_end=in_window[-1].timestamp,
                event_ids=tuple(e.id for e in in_window),
                severity=severity_for(len(in_window) / config.brute_force_failures),
                details={
                    "threshold": config.brute_force_failures,
                    "window_seconds": _seconds(config.brute_force_window),
                    "total_failures_from_ip": len(ip_events),
                    "distinct_usernames": len({e.username for e in in_window}),
                },
            )
        )
    return results


# --- Rule 2: success after failures ---------------------------------------------------


def detect_success_after_failures(
    events: list[EventRecord], config: DetectionConfig
) -> list[DetectionResult]:
    """An Accepted login preceded by >= `success_min_failures` failures within the window.

    "Preceded" means: earlier in (timestamp, id) order, and at most `success_window` before
    the login (inclusive). The failures may be for any username. If an IP has several
    accepted logins, the one with the most prior failures is reported (earliest on a tie).
    """
    relevant = [e for e in events if e.event_type in (EVENT_FAILED_PASSWORD, EVENT_ACCEPTED)]
    results = []
    for ip, ip_events in _group_by_ip(relevant).items():
        recent: deque[EventRecord] = deque()  # failures still inside the window
        best_login: EventRecord | None = None
        best_failures: list[EventRecord] = []
        for event in ip_events:
            # Forget failures that are too old for this event (the list is time-sorted).
            while recent and event.timestamp - recent[0].timestamp > config.success_window:
                recent.popleft()
            if event.event_type == EVENT_FAILED_PASSWORD:
                recent.append(event)
            elif len(recent) >= config.success_min_failures and len(recent) > len(best_failures):
                best_login, best_failures = event, list(recent)
        if best_login is None:
            continue
        # Many failures before a success looks like a successful brute force: escalate.
        critical = len(best_failures) >= config.brute_force_failures
        results.append(
            DetectionResult(
                kind=KIND_SUCCESS_AFTER_FAILURES,
                source_ip=ip,
                window_start=best_failures[0].timestamp,
                window_end=best_login.timestamp,
                event_ids=(*(e.id for e in best_failures), best_login.id),
                severity=SEVERITY_CRITICAL if critical else SEVERITY_HIGH,
                details={
                    "threshold": config.success_min_failures,
                    "window_seconds": _seconds(config.success_window),
                    "failed_count": len(best_failures),
                    "accepted_event_id": best_login.id,
                    "accepted_username": best_login.username,
                    "failed_usernames": sorted({e.username for e in best_failures})[:20],
                },
            )
        )
    return results


# --- Rule 3: path scan ----------------------------------------------------------------


def _path_without_query(path: str) -> str:
    """`/search?q=1` and `/search?q=2` are the same page: keep what is before the `?`."""
    return path.split("?", 1)[0]


def detect_path_scan(events: list[EventRecord], config: DetectionConfig) -> list[DetectionResult]:
    """>= `scan_distinct_paths` distinct paths OR >= `scan_not_found` 404s in one window.

    We slide a window over each IP's requests, keeping a counter of the paths and a count
    of 404s inside it, and remember the window that exceeds the thresholds the most.
    """
    requests = [e for e in events if e.event_type == EVENT_HTTP]
    results = []
    for ip, ip_events in _group_by_ip(requests).items():
        path_counts: dict[str, int] = {}  # path -> how many times it is in the window
        not_found = 0
        left = 0
        best_strength = 0.0
        best_range = (0, 0)
        best_stats = (0, 0)  # (distinct paths, 404s) of the best window
        for right, event in enumerate(ip_events):
            path = _path_without_query(event.path)
            path_counts[path] = path_counts.get(path, 0) + 1
            if event.status_code == 404:
                not_found += 1
            # Shrink from the left until the window is at most `scan_window` wide.
            while event.timestamp - ip_events[left].timestamp > config.scan_window:
                old_path = _path_without_query(ip_events[left].path)
                path_counts[old_path] -= 1
                if path_counts[old_path] == 0:
                    del path_counts[old_path]  # so len(path_counts) = distinct paths
                if ip_events[left].status_code == 404:
                    not_found -= 1
                left += 1
            distinct = len(path_counts)
            # "Strength": how many times over the closest threshold we are (>= 1 triggers).
            strength = max(distinct / config.scan_distinct_paths, not_found / config.scan_not_found)
            if strength >= 1 and strength > best_strength:  # strictly: earliest wins ties
                best_strength = strength
                best_range = (left, right + 1)
                best_stats = (distinct, not_found)
        if best_strength < 1:
            continue
        in_window = ip_events[best_range[0] : best_range[1]]
        results.append(
            DetectionResult(
                kind=KIND_PATH_SCAN,
                source_ip=ip,
                window_start=in_window[0].timestamp,
                window_end=in_window[-1].timestamp,
                event_ids=tuple(e.id for e in in_window),
                severity=severity_for(best_strength),
                details={
                    "distinct_paths_threshold": config.scan_distinct_paths,
                    "not_found_threshold": config.scan_not_found,
                    "window_seconds": _seconds(config.scan_window),
                    "distinct_paths": best_stats[0],
                    "not_found_count": best_stats[1],
                },
            )
        )
    return results


# --- Entry point ----------------------------------------------------------------------


def detect(
    events: list[EventRecord], config: DetectionConfig | None = None
) -> list[DetectionResult]:
    """Run every rule. Deterministic: same events (in any order) -> same results, same order."""
    config = config or DetectionConfig()
    results = [
        *detect_brute_force(events, config),
        *detect_success_after_failures(events, config),
        *detect_path_scan(events, config),
    ]
    # Fixed output order, whatever the input order was.
    return sorted(results, key=lambda r: (r.window_start, r.kind, r.source_ip))
