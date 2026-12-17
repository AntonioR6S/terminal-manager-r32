"""Terminal Manager R3.2 - candidate read-only numeric resources."""
import json
import os
from pathlib import Path

FIELDS = frozenset({
    "memory_total_mib",
    "memory_available_mib",
    "swap_total_mib",
    "swap_free_mib",
    "disk_used_percent",
    "load_1min",
})

def collect():
    memory = {}

    for line in Path("/proc/meminfo").read_text(
        encoding="ascii"
    ).splitlines():
        key, sep, value = line.partition(":")
        if sep and key in {
            "MemTotal", "MemAvailable", "SwapTotal", "SwapFree"
        }:
            memory[key] = int(value.split()[0]) // 1024

    if set(memory) != {
        "MemTotal", "MemAvailable", "SwapTotal", "SwapFree"
    }:
        raise ValueError("Incomplete memory data")

    fs = os.statvfs("/")
    if fs.f_blocks <= 0:
        raise ValueError("Invalid filesystem size")

    disk_used = 100 * (
        fs.f_blocks - fs.f_bfree
    ) / fs.f_blocks

    result = {
        "memory_total_mib": memory["MemTotal"],
        "memory_available_mib": memory["MemAvailable"],
        "swap_total_mib": memory["SwapTotal"],
        "swap_free_mib": memory["SwapFree"],
        "disk_used_percent": round(disk_used, 1),
        "load_1min": round(os.getloadavg()[0], 2),
    }

    if set(result) != FIELDS:
        raise ValueError("Unexpected output schema")

    if any(type(v) not in (int, float) or v < 0
           for v in result.values()):
        raise ValueError("Invalid metric")

    if result["disk_used_percent"] > 100:
        raise ValueError("Invalid disk percentage")

    return result

if __name__ == "__main__":
    print(json.dumps(
        collect(),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ))
