"""Non-privileged /proc sampler. Returns aggregate numeric metrics and allowlisted process classes."""
import math
import os
import time
from pathlib import Path

PROC = Path('/proc')
# Exact process comm values; anything not explicitly listed is not disclosed.
CATEGORIES = {
    'chrome': 'browser',
    'chromium': 'browser',
    'VBoxHeadless': 'virtual_machine',
    'gnome-shell': 'desktop',
    'tailscaled': 'network_service',
    'tunnel-client': 'mcp_runtime',
}


def _readtext(path, limit=65536):
    with path.open('rt', encoding='ascii', errors='replace') as file:
        return file.read(limit)


def _cpu_ticks():
    head = _readtext(PROC / 'stat', 512).splitlines()[0].split()
    if not head or head[0] != 'cpu' or len(head) < 8:
        raise ValueError('Invalid CPU counters')
    numbers = [int(v) for v in head[1:8]]
    total = sum(numbers)
    idle = numbers[3] + numbers[4]
    return total, idle


def _memory():
    values = {}
    for line in _readtext(PROC / 'meminfo', 8192).splitlines():
        if ':' not in line:
            continue
        name, rest = line.split(':', 1)
        if name in ('MemTotal','MemAvailable','SwapTotal','SwapFree'):
            parts = rest.split()
            if len(parts) >= 2 and parts[1] == 'kB':
                values[name] = int(parts[0])
    if set(values) != {'MemTotal','MemAvailable','SwapTotal','SwapFree'}:
        raise ValueError('Missing memory fields')
    return {
        'ram_total_gib': round(values['MemTotal']/1048576, 2),
        'ram_available_gib': round(values['MemAvailable']/1048576, 2),
        'swap_used_gib': round((values['SwapTotal']-values['SwapFree'])/1048576, 2),
    }


def _processes():
    """Read fixed proc stat fields only; never read cmdline, exe, cwd or environment."""
    result = {}
    count = 0
    for path in PROC.iterdir():
        if not path.name.isdecimal():
            continue
        count += 1
        if count > 131072:
            break
        try:
            stat = _readtext(path / 'stat', 4096)
            left, right = stat.index('('), stat.rfind(')')
            if left < 0 or right <= left:
                continue
            category = CATEGORIES.get(stat[left+1:right])
            if category is None:
                continue
            parts = stat[right+1:].split()
            if len(parts) <= 21:
                continue
            ticks = int(parts[11]) + int(parts[12])
            rss_pages = max(0,int(parts[21]))
            pid = int(path.name)
            # pid is only a temporary internal correlation key and is NEVER emitted.
            result[pid] = (category, ticks, rss_pages)
        except (OSError, IndexError, ValueError, UnicodeError):
            continue
    return result


def collect_sample():
    """Measure CPU over ~0.4 s; category CPU is percent of ONE core."""
    tick_hz = os.sysconf('SC_CLK_TCK')
    page_size = os.sysconf('SC_PAGE_SIZE')
    assert 10 <= tick_hz <= 10000 and 1024 <= page_size <= 1048576
    first_cpu = _cpu_ticks()
    first_procs = _processes()
    start = time.monotonic()
    time.sleep(0.40)
    elapsed = time.monotonic() - start
    second_cpu = _cpu_ticks()
    second_procs = _processes()
    total_delta = second_cpu[0] - first_cpu[0]
    idle_delta = second_cpu[1] - first_cpu[1]
    cpu = round(max(0., min(100., 100.*(total_delta-idle_delta)/total_delta)), 1) if total_delta>0 else None
    stats = {}
    for pid, (category, ticks, pages) in second_procs.items():
        if category not in stats:
            stats[category] = {'category':category,'instances':0,'cpu_pct_one_core':0.0,'rss_mib':0.0}
        entry = stats[category]
        entry['instances'] += 1
        entry['rss_mib'] += pages * page_size / 1048576
        if pid in first_procs and first_procs[pid][0] == category:
            delta = max(0,ticks-first_procs[pid][1])
            entry['cpu_pct_one_core'] += 100 * delta / (tick_hz*elapsed)
    values = list(stats.values())
    for row in values:
        row['rss_mib'] = round(row['rss_mib'], 1)
        row['cpu_pct_one_core'] = round(row['cpu_pct_one_core'], 1)
    values.sort(key=lambda r:(-r['cpu_pct_one_core'],r['category']))
    return {
        'sample_seconds':round(elapsed,2),
        'cpu_total_percent':cpu,
        'cpu_cores':os.cpu_count() if (os.cpu_count() or 0) <= 4096 else None,
        'load_average':[round(x,2) for x in os.getloadavg()],
        **_memory(),
        'process_categories':values[:6],
        'process_visibility':'allowlisted_partial_nonprivileged',
    }
