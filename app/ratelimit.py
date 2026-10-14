
"""Tiny in-memory sliding-window limiter (per process)."""
import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    """At most `limit` recorded hits per key within `window_seconds`. Thread-safe, per process."""
    def __init__(self, limit: int, window_seconds: int):
        """Set the limit, window length, and per-key hit storage."""
        self.limit = limit
        self.window = window_seconds
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, q: deque, now: float) -> None:
        """Drop hits older than the window."""
        while q and now - q[0] > self.window:
            q.popleft()

    def check(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) without counting a hit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            self._prune(q, now)
            if len(q) >= self.limit:
                return False, max(
                    1, int(self.window - (now - q[0]))
                )
            return True, 0

    def hit(self, key: str) -> None:
        """Record one hit for `key`."""
        with self._lock:
            self._hits[key].append(time.monotonic())

    def reset(self) -> None:
        """Forget all hits (used by tests)."""
        with self._lock:
            self._hits.clear()
