"""Small, dependency-free Prometheus text metrics for the single-process API."""
import threading
from collections import Counter


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class Metrics:
    """Thread-safe request counters and latency sums, keyed by low-cardinality route labels."""

    def __init__(self):
        self._lock = threading.Lock()
        self._requests: Counter[tuple[str, str, int]] = Counter()
        self._duration_count: Counter[tuple[str, str]] = Counter()
        self._duration_sum: Counter[tuple[str, str]] = Counter()

    def record(self, method: str, path: str, status: int, duration_seconds: float) -> None:
        key = (method, path, status)
        duration_key = (method, path)
        with self._lock:
            self._requests[key] += 1
            self._duration_count[duration_key] += 1
            self._duration_sum[duration_key] += max(0.0, duration_seconds)

    def render(self) -> str:
        with self._lock:
            requests = sorted(self._requests.items())
            duration_count = sorted(self._duration_count.items())
            duration_sum = sorted(self._duration_sum.items())
        lines = [
            "# HELP opentrust_http_requests_total Total HTTP requests processed.",
            "# TYPE opentrust_http_requests_total counter",
        ]
        for (method, path, status), count in requests:
            labels = (
                f'method="{_escape_label(method)}",path="{_escape_label(path)}",status="{status}"'
            )
            lines.append(f"opentrust_http_requests_total{{{labels}}} {count}")
        lines.extend([
            "# HELP opentrust_http_request_duration_seconds_sum Total request duration in seconds.",
            "# TYPE opentrust_http_request_duration_seconds_sum counter",
        ])
        for (method, path), total in duration_sum:
            labels = f'method="{_escape_label(method)}",path="{_escape_label(path)}"'
            lines.append(f"opentrust_http_request_duration_seconds_sum{{{labels}}} {total:.6f}")
        lines.extend([
            "# HELP opentrust_http_request_duration_seconds_count Requests included in duration sum.",
            "# TYPE opentrust_http_request_duration_seconds_count counter",
        ])
        for (method, path), count in duration_count:
            labels = f'method="{_escape_label(method)}",path="{_escape_label(path)}"'
            lines.append(f"opentrust_http_request_duration_seconds_count{{{labels}}} {count}")
        return "\n".join(lines) + "\n"
