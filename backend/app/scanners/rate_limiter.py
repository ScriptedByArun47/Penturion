"""Thread-safe token-bucket RequestLimiter for PENTURION agents."""

from __future__ import annotations

import threading
import time


class TokenBucketRequestLimiter:
    """Enforce per-second request rate limits and bounded per-host concurrency."""

    def __init__(
        self,
        requests_per_second: int = 10,
        max_concurrent_per_host: int = 5,
    ) -> None:
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be positive")
        if max_concurrent_per_host <= 0:
            raise ValueError("max_concurrent_per_host must be positive")

        self.requests_per_second = float(requests_per_second)
        self.max_concurrent_per_host = max_concurrent_per_host

        self._lock = threading.Lock()
        self._capacity = float(max(1, requests_per_second))
        self._tokens = self._capacity
        self._last_refill = time.monotonic()
        self._in_flight: dict[str, int] = {}

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0:
            self._tokens = min(
                self._capacity,
                self._tokens + elapsed * self.requests_per_second,
            )
            self._last_refill = now

    def acquire(self, host: str, timeout: float | None = None) -> bool:
        """Acquire a rate-limit token and concurrency slot for host."""
        key = (host or "_default_").lower()
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)

        while True:
            with self._lock:
                now = time.monotonic()
                self._refill(now)

                active = self._in_flight.get(key, 0)
                if self._tokens >= 1.0 and active < self.max_concurrent_per_host:
                    self._tokens -= 1.0
                    self._in_flight[key] = active + 1
                    return True

                if deadline is not None and now >= deadline:
                    return False

                wait_for_token = (
                    (1.0 - self._tokens) / self.requests_per_second
                    if self._tokens < 1.0
                    else 0.02
                )
                sleep_time = min(0.05, max(0.005, wait_for_token))
                if deadline is not None:
                    sleep_time = min(sleep_time, max(0.0, deadline - now))

            time.sleep(sleep_time)

    def release(self, host: str) -> None:
        """Release a previously acquired concurrency slot for host."""
        key = (host or "_default_").lower()
        with self._lock:
            active = self._in_flight.get(key, 0)
            if active <= 1:
                self._in_flight.pop(key, None)
            else:
                self._in_flight[key] = active - 1
