"""Per-context attempt tracking: N(t).

A diagnostic context is (finding_id, test_id): the same test counts attempts independently for each
finding, and different tests never share a counter. Contexts never leak into each other.
"""

from __future__ import annotations

from collections import defaultdict


class AttemptTracker:
    def __init__(self) -> None:
        self._n: dict[tuple[str, str], int] = defaultdict(int)

    def attempts(self, context: str, test_id: str) -> int:
        return self._n[(context, test_id)]

    def record(self, context: str, test_id: str) -> int:
        self._n[(context, test_id)] += 1
        return self._n[(context, test_id)]

    def snapshot(self, context: str) -> dict[str, int]:
        return {t: n for (c, t), n in sorted(self._n.items()) if c == context}
