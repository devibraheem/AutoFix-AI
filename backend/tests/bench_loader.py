"""Load a benchmark `server.py` under a UNIQUE module name.

Every benchmark folder has a file called `server.py`. `from server import X` after a `sys.path.insert` only works while no other
test module has already put a different `server` into sys.modules, so a full test run failed at collection (perf vs. security)
while each file passed alone."""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load_bench_server(folder: str):  # noqa: ANN201
    name = f"bench_server_{folder}"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "benchmark" / folder / "server.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod
