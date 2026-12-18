"""Compare measured units, never accept an empty or truncated benchmark run."""
import math
from pathlib import Path
import re
import sys

BUDGETS = {
    "MeshControlPlane": ("ms/p95", 180),
    "Propagation50": ("ms/p95", 45),
    "CachedGRPC": ("ms/p99", 12),
    "ColdPolicy": ("ms/p99", 45),
    "ColdIsolate": ("ns/op", 20_000_000),
    "Federation10M": ("ms/p95", 120),
    "DeepCursor10M": ("ms/p95", 120),
    "Hook/reuse": ("core-%@10events/s", 1.5),
}


def verify(text):
    seen = set()
    for line in text.splitlines():
        if not line.startswith("Benchmark"):
            continue
        name, samples, *measurements = line.split()
        name = re.sub(r"-\d+$", "", name.removeprefix("Benchmark"))
        if name not in BUDGETS:
            continue
        unit, budget = BUDGETS[name]
        index = measurements.index(unit)
        if index < 1 or int(samples) < 20:
            raise ValueError(f"insufficient measurements for {name}")
        value = float(measurements[index - 1])
        if not math.isfinite(value) or not 0 < value < budget:
            raise ValueError(f"{name} observed {value} {unit}, required below {budget}")
        if name == "Propagation50":
            cold_index = measurements.index("ms/first20-p95")
            if cold_index < 1 or int(samples) < 200:
                raise ValueError("Propagation requires the initial 20 and a full 200 updates")
            cold = float(measurements[cold_index - 1])
            if not math.isfinite(cold) or not 0 < cold < budget:
                raise ValueError(f"Propagation50 initial 20 observed {cold} ms/p95, required below {budget}")
        seen.add(name)
    if seen != set(BUDGETS):
        raise ValueError(f"missing benchmarks {set(BUDGETS) - seen}")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).read_text())
