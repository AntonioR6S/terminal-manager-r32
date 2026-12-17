"""Restricted CPU and temperature diagnostic, not raw lscpu or sensors output."""
from hardware_safe import architecture, cpu_model, cpu_temperature, logical_cpus


def collect():
    temp, _ = cpu_temperature()
    return {
        'read_only': True,
        'architecture': architecture(),
        'cpu_model': cpu_model(),
        'logical_cpus': logical_cpus(),
        'cpu_temperature_c': temp,
        'temperature_source': 'sysfs_hwmon' if temp is not None else 'not_observable',
    }
