"""In-memory DNS latency samples for the dashboard.

Durations are measured with a monotonic clock and kept only as bounded aggregates
for a recent window. Client addresses and query names are never stored.
"""

from __future__ import annotations

import math
import statistics
import time
from collections import deque
from typing import NamedTuple

WINDOW_SECONDS = 300
SAMPLE_CAP = 4096
WINDOW_LABEL = "Last 5 minutes"


class LatencySummary(NamedTuple):
    median_ms: float | None
    p95_ms: float | None
    count: int


class MetricsSnapshot(NamedTuple):
    window_seconds: int
    window_label: str
    handling: LatencySummary
    upstream: LatencySummary
    handling_capped: bool
    upstream_capped: bool


def percentile(values: list[float], p: float) -> float | None:
    """Nearest-rank percentile of an unsorted sample list. `p` is 0–100."""
    if not values:
        return None
    ordered = sorted(values)
    if p <= 0:
        return ordered[0]
    if p >= 100:
        return ordered[-1]
    rank = max(1, math.ceil(p / 100.0 * len(ordered)))
    return ordered[rank - 1]


class LatencySeries:
    """Recent durations in milliseconds. Oldest samples leave first when the window or cap is exceeded."""

    def __init__(self, window: float = WINDOW_SECONDS, cap: int = SAMPLE_CAP, clock=time.monotonic):
        self.window, self.cap, self.clock = window, cap, clock
        self._samples: deque[tuple[float, float]] = deque()
        self.capped = False

    def observe(self, duration_ms: float) -> None:
        now = self.clock()
        if duration_ms < 0:
            duration_ms = 0.0
        self._expire(now)
        self._samples.append((now, duration_ms))
        while len(self._samples) > self.cap:
            self._samples.popleft()
            self.capped = True

    def summary(self) -> LatencySummary:
        now = self.clock()
        self._expire(now)
        values = [duration for _, duration in self._samples]
        if not values:
            return LatencySummary(None, None, 0)
        return LatencySummary(statistics.median(values), percentile(values, 95), len(values))

    def _expire(self, now: float) -> None:
        cutoff = now - self.window
        while self._samples and self._samples[0][0] < cutoff:
            self._samples.popleft()


class DnsMetrics:
    """Handling time for every reply, and upstream time only when a resolver was asked."""

    def __init__(self, window: float = WINDOW_SECONDS, cap: int = SAMPLE_CAP, clock=time.monotonic):
        self.window = window
        self.handling = LatencySeries(window, cap, clock)
        self.upstream = LatencySeries(window, cap, clock)

    def observe_handling(self, duration_ms: float) -> None:
        self.handling.observe(duration_ms)

    def observe_upstream(self, duration_ms: float) -> None:
        self.upstream.observe(duration_ms)

    def snapshot(self) -> MetricsSnapshot:
        seconds = int(self.window)
        label = WINDOW_LABEL if seconds == WINDOW_SECONDS else f"Last {seconds} seconds"
        return MetricsSnapshot(
            seconds, label, self.handling.summary(), self.upstream.summary(),
            self.handling.capped, self.upstream.capped,
        )
