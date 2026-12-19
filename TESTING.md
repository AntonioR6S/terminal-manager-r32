# Testing and acceptance

Use a disposable Linux environment, never the existing reference/production
host. The source must first be verified against `SHA256SUMS` and a trusted
commit. Some fixtures intentionally require root and create temporary Unix
socket, SQLite, ownership and UID-separation fixtures. Do not run root fixtures
from an operator-writable checkout or on a machine with an installed Terminal
Manager runtime. Use a separate verified copy in root custody and verify the
absence of runtime accounts, paths and units before and after the fixtures.

The actual supported package is built as a non-root user. The three independent
fixture suites are executed separately. In the root-owned fixture environment,
use `umask 022` for the test process so explicitly created non-root fixture
directories are traversable; the source and evidence parent directories remain
protected.

```sh
python3 -B -m unittest discover -s distribution -p 'test_*.py' -v
PYTHONPATH=portable python3 -B -m unittest discover -s portable -p 'test_*.py' -v
python3 -B -m unittest discover -s modern -p 'test_*.py' -v
```

The preceding RC2-5 candidate passed 35 Distribution, 90 Portable and 5 Modern
fixture tests in Ubuntu WSL, with zero skipped tests, reproducible packaging
and a scoped live Mint update/rollback/update and local/loopback SSH boundary
campaign. RC2-6 adds a packaging-license test; expected totals for its fresh
campaign are 36, 90 and 5 (131 total), with zero skips. They are expectations,
not themselves an RC2-6 test result.

Build twice from the same committed tree on a disposable Linux build host and
compare both `.deb` files byte for byte. Extract a build and verify every file
listed in its `PAYLOAD_SHA256SUMS`. RC2-6 expects 54 entries, including the
GPLv3 license, Debian copyright, dependency notices and security policy.
Fresh live installation, publisher authenticity and final release sign-off remain
separate gates. The fixture suites do not certify every systemd, optional
integration, third-party client, network or interrupted-power scenario.

## RC2-7 delta (not yet executed)

Fourteen additional distribution fixtures cover the guided wizard, fixed argv,
consent and early failure boundaries, local MCP response validation, exact managed
sudoers rule publication, idempotence, rollback and unsafe existing files.
Expected suite totals: 50 Distribution, 90 Portable, 5 Modern (145 total).
The RC2-7 package has 58 payload checksum entries and the signed runtime remains
43 files. Live VM acceptance must verify the terminal launcher, fresh install,
client rule and NoNewPrivileges, revocation, uninstall/reinstall with retained
state, and no new service activation or transport. Publisher authentication
and release review are separate gates.
