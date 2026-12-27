"""Workload gate: performance measurements must not be disturbed by other scans (and vice versa).

Functional (A1), HCI (A2), security (A3), orchestrator and repair runs take the gate in SHARED mode (they may overlap with each other);
a performance measurement takes it EXCLUSIVELY: it waits until no shared holder is active, and while it waits or measures NEW shared holders queue
behind it (so a measurement cannot be starved and cannot overlap with other workloads). The wait is bounded: if other work does not finish in time the
measurement is refused (`GateBusy`) instead of producing numbers taken under load. Thread-based (the managers run each job in its own thread).
Limitation: this guards AutoFix's own workloads in this process; other processes on the machine can still disturb a measurement (Lighthouse's CPU
benchmark index and run warnings are recorded per run so a loaded machine is visible in the report).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any


class GateBusy(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class WorkloadGate:
    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._shared: dict[int, str] = {}
        self._exclusive: str | None = None
        self._waiting_exclusive = 0
        self._next = 0

    @contextmanager
    def shared(self, name: str) -> Iterator[None]:
        with self._cond:
            self._cond.wait_for(lambda: self._exclusive is None and self._waiting_exclusive == 0)
            self._next += 1
            token = self._next
            self._shared[token] = name
        try:
            yield
        finally:
            with self._cond:
                self._shared.pop(token, None)
                self._cond.notify_all()

    @contextmanager
    def exclusive(self, name: str, timeout: float) -> Iterator[dict[str, Any]]:
        """Yields {"waited_seconds", "others_running_at_request": [...]}. Raises GateBusy if the gate is not free within `timeout`."""
        t0 = time.monotonic()
        with self._cond:
            others = sorted(self._shared.values()) + ([self._exclusive] if self._exclusive else [])
            self._waiting_exclusive += 1
            try:
                ok = self._cond.wait_for(
                    lambda: not self._shared and self._exclusive is None, timeout=timeout
                )
            finally:
                self._waiting_exclusive -= 1
            if not ok:
                self._cond.notify_all()
                raise GateBusy(
                    f"other workloads were still running after {int(timeout)}s ({', '.join(others) or 'unknown'}): a performance measurement under load would be misleading"
                )
            self._exclusive = name
        try:
            yield {"waited_seconds": round(time.monotonic() - t0, 2), "others_running_at_request": others}
        finally:
            with self._cond:
                self._exclusive = None
                self._cond.notify_all()

    def snapshot(self) -> dict[str, Any]:
        with self._cond:
            return {
                "shared_active": sorted(self._shared.values()),
                "exclusive_active": self._exclusive,
                "exclusive_waiting": self._waiting_exclusive,
            }


_gate = WorkloadGate()


def get_gate() -> WorkloadGate:
    return _gate


def reset_gate() -> None:
    global _gate
    _gate = WorkloadGate()
