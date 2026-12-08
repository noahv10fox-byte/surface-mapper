"""Simple token-bucket-ish rate limiter."""

from __future__ import annotations

import time


class RateLimiter:
    def __init__(self, rate: float = 1.0) -> None:
        # requests per second
        self.interval = 1.0 / max(rate, 0.01)
        self._last = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        delta = now - self._last
        if delta < self.interval:
            time.sleep(self.interval - delta)
        self._last = time.monotonic()
