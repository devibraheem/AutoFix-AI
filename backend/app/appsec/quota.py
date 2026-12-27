"""Scan quotas for A3: concurrency, scans per host per hour, scans per day. In-memory (resets on restart; documented limitation)."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable


class QuotaExceeded(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Lease:
    def __init__(self, quota: ScanQuota) -> None:
        self._quota, self._done = quota, False

    def release(self) -> None:
        if not self._done:
            self._done = True
            self._quota._release()  # noqa: SLF001


class ScanQuota:
    def __init__(
        self,
        *,
        max_concurrent: int,
        per_host_per_hour: int,
        per_day: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.max_concurrent, self.per_host_per_hour, self.per_day, self._clock = (
            max_concurrent,
            per_host_per_hour,
            per_day,
            clock,
        )
        self._lock = threading.Lock()
        self._running = 0
        self._by_host: dict[str, deque[float]] = defaultdict(deque)
        self._all: deque[float] = deque()

    def acquire(self, host: str) -> Lease:
        now, host = self._clock(), host.lower()
        with self._lock:
            while self._all and now - self._all[0] > 86400:
                self._all.popleft()
            hq = self._by_host[host]
            while hq and now - hq[0] > 3600:
                hq.popleft()
            if self._running >= self.max_concurrent:
                raise QuotaExceeded(
                    f"too many security scans are running ({self._running}/{self.max_concurrent})"
                )
            if len(hq) >= self.per_host_per_hour:
                raise QuotaExceeded(
                    f"quota: at most {self.per_host_per_hour} security scans per host per hour (host '{host}')"
                )
            if len(self._all) >= self.per_day:
                raise QuotaExceeded(f"quota: at most {self.per_day} security scans per day")
            self._running += 1
            hq.append(now)
            self._all.append(now)
        return Lease(self)

    def _release(self) -> None:
        with self._lock:
            self._running = max(0, self._running - 1)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "running": self._running,
                "max_concurrent": self.max_concurrent,
                "scans_last_24h": len(self._all),
            }


_quota: ScanQuota | None = None


def get_quota(settings) -> ScanQuota:  # noqa: ANN001
    global _quota
    if _quota is None:
        _quota = ScanQuota(
            max_concurrent=settings.security_max_concurrent,
            per_host_per_hour=settings.security_scans_per_host_per_hour,
            per_day=settings.security_scans_per_day,
        )
    return _quota


def reset_quota() -> None:
    global _quota
    _quota = None
