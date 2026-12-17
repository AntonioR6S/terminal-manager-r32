"""Read-only, bounded systemd health for a fixed, reviewed list of units."""
from services_safe import UNITS,unit_status,failed_count

def collect():
    return {
        'read_only':True,
        'units':{alias:unit_status(alias) for alias in UNITS},
        'failed_units_count':failed_count(),
        'coverage':'system_units_allowlist_only',
        'notice':'States only; no logs, command lines, unit definitions, identifiers or user-session inspection',
    }
