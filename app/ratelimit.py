"""Tiny in-memory sliding-window limiter (per process; fine for this single-process app).
For multi-process deployment, move this to Redis or the DB."""
import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: int):
        self.limit, self.window = limit, window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, q: deque, now: float) -> None:
        while q and now - q[0] > self.window:
            q.popleft()

    def check(self, key: str) -> tuple[bool, int]:
        """(allowed, retry_after_seconds). Does not count a hit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            self._prune(q, now)
            if len(q) >= self.limit:
                return False, max(1, int(self.window - (now - q[0])))
            return True, 0

    def hit(self, key: str) -> None:
        with self._lock:
            self._hits[key].append(time.monotonic())

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
