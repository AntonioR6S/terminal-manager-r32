"""Bounded, redacted CPU hardware readings; no privileged device access."""
import os
import platform
import re
from pathlib import Path

_SAFE_CPU_MODEL = re.compile(r'[\w .(),+/-]{1,100}', flags=re.ASCII)
_SAFE_KERNEL = re.compile(r'[A-Za-z0-9.+_-]{1,80}', flags=re.ASCII)


def cpu_model():
    try:
        with Path('/proc/cpuinfo').open('rt', encoding='ascii', errors='replace') as stream:
            text = stream.read(262144)
        for line in text.splitlines():
            if ':' not in line:
                continue
            name, value = line.split(':', 1)
            if name.strip().lower() not in ('model name', 'hardware'):
                continue
            model = value.strip()
            if _SAFE_CPU_MODEL.fullmatch(model):
                return model
    except OSError:
        pass
    return None


def logical_cpus():
    count = os.cpu_count()
    return count if type(count) is int and 1 <= count <= 4096 else None


def architecture():
    value = platform.machine()
    return value if value in ('x86_64', 'aarch64', 'armv7l', 'i686') else 'unknown'


def kernel_release():
    value = platform.release()
    return value if _SAFE_KERNEL.fullmatch(value) else None


def cpu_temperature():
    """CPU sensor only; ACPI ambient temp is never reported as CPU temp."""
    temperatures = []
    criticals = []
    try:
        paths = sorted(Path('/sys/class/hwmon').glob('hwmon*'))[:64]
    except OSError:
        return None, None

    for hwmon in paths:
        try:
            sensor = (hwmon / 'name').read_text(encoding='ascii').strip()
            if sensor not in ('coretemp', 'k10temp', 'zenpower', 'cpu_thermal'):
                continue
            for index in range(1, 17):
                input_path = hwmon / f'temp{index}_input'
                if not input_path.is_file():
                    continue
                t = int(input_path.read_text(encoding='ascii').strip()) / 1000
                if -20 <= t <= 125:
                    temperatures.append(round(t, 1))
                crit_path = hwmon / f'temp{index}_crit'
                if crit_path.is_file():
                    crit = int(crit_path.read_text(encoding='ascii').strip()) / 1000
                    if 40 <= crit <= 125:
                        criticals.append(round(crit, 1))
        except (OSError, ValueError, UnicodeError):
            continue
    return (max(temperatures) if temperatures else None,
            min(criticals) if criticals else None)
