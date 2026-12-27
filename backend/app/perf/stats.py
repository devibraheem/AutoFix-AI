"""Measurement variability across repeated runs."""

from __future__ import annotations

import statistics
from typing import Any

CV_STABLE = 0.10  # coefficient of variation up to 10% = stable (A4 convention, documented)
CLS_STABLE_RANGE = 0.02  # CLS is near zero for good pages: judge it by absolute range instead
NOISE_FLOOR = 0.15  # a spread smaller than 15% of the metric's "good" threshold cannot change a classification: treated as stable (A4 convention)


def summarize(values: list[float]) -> dict[str, Any]:
    n = len(values)
    if n == 0:
        return {"n": 0}
    med = statistics.median(values)
    sd = statistics.stdev(values) if n > 1 else 0.0
    mean = statistics.fmean(values)
    return {
        "n": n,
        "values": [round(v, 4) for v in values],
        "median": round(med, 4),
        "mean": round(mean, 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
        "stdev": round(sd, 4),
        "cv": round(sd / mean, 4) if mean else 0.0,
        "range": round(max(values) - min(values), 4),
    }


def stability(metric: str, s: dict[str, Any], good: float | None = None) -> str:
    """stable | unstable | insufficient_runs. Relative spread (CV) is misleading near zero, so a small absolute spread also counts as stable."""
    if s.get("n", 0) < 2:
        return "insufficient_runs"
    if metric == "CLS":
        return "stable" if s["range"] <= CLS_STABLE_RANGE or s["cv"] <= CV_STABLE else "unstable"
    if good is not None and s["range"] <= NOISE_FLOOR * good:
        return "stable"
    return "stable" if s["cv"] <= CV_STABLE else "unstable"
