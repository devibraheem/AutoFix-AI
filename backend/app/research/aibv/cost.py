"""Execution cost C(t): derived from measured wall-clock time, normalised.

Measurement: `scripts/calibrate_aibv_costs.py` executes every real diagnostic test on real benchmark
findings (>= 3 samples each) and stores per-test durations in cost_calibration.json.

Normalisation rule (documented, deterministic):
    m_t     = median measured duration of test t, in seconds
    FLOOR   = 0.05 s   (per-test scheduling/IO overhead; stops file-read tests with ~0 ms from making
                        ratios explode and guarantees C > 0)
    C(t)    = (m_t + FLOOR) / (min_u m_u + FLOOR)

So the cheapest test costs exactly 1.0 and every other cost is its time relative to it. If no calibration
file exists the model degrades to uniform C = 1.0 and says so (`source == "uniform-uncalibrated"`);
values are never invented.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Mapping
from pathlib import Path

FLOOR_SECONDS = 0.05
DEFAULT_FILE = Path(__file__).with_name("cost_calibration.json")


class CostModel:
    def __init__(self, costs: Mapping[str, float], source: str, test_ids: tuple[str, ...]) -> None:
        for t, c in costs.items():
            if not c > 0:
                raise ValueError(f"cost for {t} must be > 0, got {c}")
        self._costs = dict(costs)
        self.source = source
        self._test_ids = test_ids

    def cost(self, test_id: str) -> float:
        if test_id in self._costs:
            return self._costs[test_id]
        if self.source == "uniform-uncalibrated":
            return 1.0
        raise KeyError(f"no calibrated cost for {test_id}")

    def as_dict(self) -> dict[str, float]:
        return {t: self.cost(t) for t in self._test_ids}

    @staticmethod
    def normalise(median_seconds: Mapping[str, float]) -> dict[str, float]:
        base = min(median_seconds.values()) + FLOOR_SECONDS
        return {t: (m + FLOOR_SECONDS) / base for t, m in median_seconds.items()}

    @classmethod
    def from_samples(cls, samples: Mapping[str, list[float]], source: str) -> CostModel:
        medians = {t: statistics.median(v) for t, v in samples.items() if v}
        return cls(cls.normalise(medians), source, tuple(sorted(medians)))

    @classmethod
    def uniform(cls, test_ids: tuple[str, ...]) -> CostModel:
        return cls({t: 1.0 for t in test_ids}, "uniform-uncalibrated", test_ids)

    @classmethod
    def load(cls, test_ids: tuple[str, ...], path: Path | str = DEFAULT_FILE) -> CostModel:
        p = Path(path)
        if not p.exists():
            return cls.uniform(test_ids)
        data = json.loads(p.read_text(encoding="utf-8"))
        samples = {t: [float(x) for x in v["samples_seconds"]] for t, v in data["tests"].items()}
        missing = [t for t in test_ids if t not in samples]
        if missing:
            raise ValueError(f"calibration file lacks tests: {missing}")
        return cls.from_samples(samples, f"calibrated:{p.name}:{data.get('measured_at', '?')}")
