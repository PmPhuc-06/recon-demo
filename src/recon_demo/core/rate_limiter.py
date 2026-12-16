"""Monotonic rate limiter for outbound queries and active probes."""

from __future__ import annotations

import threading
import time


class RateLimiter:
    """Enforces a maximum request rate using time.monotonic()."""

    def __init__(self, requests_per_minute: int = 10) -> None:
        if requests_per_minute <= 0:
            raise ValueError("requests_per_minute must be a positive integer.")
        self.requests_per_minute = requests_per_minute
        self._min_interval = 60.0 / requests_per_minute
        self._last_request: float | None = None
        self._lock = threading.Lock()

    def acquire(self) -> float:
        """Block until the next request slot is available and return seconds slept."""
        with self._lock:
            now = time.monotonic()
            slept = 0.0
            if self._last_request is not None:
                elapsed = now - self._last_request
                remaining = self._min_interval - elapsed
                if remaining > 0:
                    time.sleep(remaining)
                    slept = remaining
                    now = time.monotonic()
            self._last_request = now
            return slept

    def wait(self) -> float:
        """Alias for acquire()."""
        return self.acquire()
