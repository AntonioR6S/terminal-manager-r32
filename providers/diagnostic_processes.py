"""Aggregated allowlisted process classes; never exposes PIDs or arbitrary process names."""
from performance_safe import collect_sample


def collect():
    data = collect_sample()
    return {
        'read_only':True,
        'sample_seconds':data['sample_seconds'],
        'top_categories_cpu':data['process_categories'][:5],
        'top_categories_memory':sorted(data['process_categories'],
            key=lambda row:(-row['rss_mib'], row['category']))[:5],
        'visibility':'allowlisted_partial_nonprivileged',
        'notice':'Aggregate only; PID, executable path, command line and usernames omitted',
    }
