"""Bounded in-process sliding-window rate limiter for the single-node service."""
import math
import os
import threading
import time
from collections import OrderedDict, deque


class RateLimiter:
    """Thread-safe per-client limiter with bounded memory use."""

    def __init__(self, limit: int = 120, window_seconds: int = 60, max_clients: int = 10_000):
        if limit < 1 or window_seconds < 1 or max_clients < 1:
            raise ValueError("rate-limit settings must be positive integers")
        if limit > 10_000 or window_seconds > 3_600 or max_clients > 100_000:
            raise ValueError("rate-limit settings exceed supported bounds")
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "RateLimiter":
        return cls(
            limit=int(os.getenv("OPENTRUST_RATE_LIMIT_REQUESTS", "120")),
            window_seconds=int(os.getenv("OPENTRUST_RATE_LIMIT_WINDOW_SECONDS", "60")),
            max_clients=int(os.getenv("OPENTRUST_RATE_LIMIT_MAX_CLIENTS", "10000")),
        )

    def check(self, client_id: str, now: float | None = None) -> int | None:
        """Return Retry-After seconds when limited, otherwise record and allow the request."""
        current = time.monotonic() if now is None else now
        key = client_id or "unknown"
        cutoff = current - self.window_seconds
        with self._lock:
            events = self._events.get(key)
            if events is None:
                events = deque()
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= self.limit:
                retry_after = max(1, math.ceil(events[0] + self.window_seconds - current))
                self._events[key] = events
                self._events.move_to_end(key)
                return retry_after
            events.append(current)
            self._events[key] = events
            self._events.move_to_end(key)
            while len(self._events) > self.max_clients:
                self._events.popitem(last=False)
        return None
