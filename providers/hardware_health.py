"""Nonprivileged health check: CPU temperature; SSD SMART explicitly unavailable."""
from hardware_safe import cpu_temperature


def collect():
    temp, crit = cpu_temperature()
    return {
        'read_only': True,
        'cpu_temperature_c': temp,
        'cpu_critical_c': crit,
        'cpu_temperature_observable': temp is not None,
        'ssd_smart_status': 'not_observable',
        'ssd_health_passed': None,
        'notice': 'SSD SMART requires restricted device access; no SMART health claim is made',
    }
