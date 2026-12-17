# Third-party software and dependency notices

Terminal Manager R3.2 is a Python application distributed as a Debian bootstrap
package. The project is intended to be licensed GPL-3.0-only. The bootstrap does
not vendor the Python interpreter, cryptography library, system utilities,
OpenSSH, AI clients, or third-party transport clients.

The package declares the following independent system dependencies. The
versions and license information below reflect the Linux Mint 22.3 acceptance
environment for the preceding RC2-5 candidate, not pinned build inputs or
an exhaustive transitive license inventory.

| Package | Observed version | License family or applicable package notices | Relationship |
|---|---|---|---|
| python3 | 3.12.3-0ubuntu2.1 | PSF and accompanying Python notices | Separately installed interpreter and standard library |
| python3-cryptography | 41.0.7-4ubuntu0.4 | Debian package copyright identifies upstream Apache-2.0 and Debian packaging Expat | Separately installed imported library |
| openssl | 3.0.13-0ubuntu3.18 | Apache-2.0 and additional notices in the distribution package | Separately installed utility |
| systemd | 255.4-1ubuntu8.19 | LGPL/GPL and other notices in the distribution package | System service manager, separate executable |
| apt | 2.8.4ubuntu0.1 | GPL and other notices in the distribution package | Separate package-management executable |
| passwd | 1:4.13+dfsg1-4ubuntu3.2 | GPL, BSD and other notices in the distribution package | Separate account-management tools |
| util-linux | 2.39.3-9ubuntu6.7 | GPL, LGPL, BSD and other notices in the distribution package | Separate system tools including setpriv |
| sudo | 1.9.15p5-3ubuntu5.24.04.4 | ISC, BSD, GPL and other notices in the distribution package | Separate privilege-delegation executable |

Consult the actual installed package notices at
`/usr/share/doc/<package>/copyright` on Debian-family systems. Upstream
cryptography offers its own Apache-2.0/BSD-3-Clause licensing choices; the
distribution's packaging and its dependencies can have different notices.

Primary upstream information:

- Python: <https://docs.python.org/3/license.html>
- cryptography: <https://github.com/pyca/cryptography/blob/main/LICENSE>
- Apache License 2.0: <https://www.apache.org/licenses/LICENSE-2.0>
- GNU GPLv3: <https://www.gnu.org/licenses/gpl-3.0.html>

No additional third-party source or binary was identified inside the fixed RC2-5
bootstrap payload during the preliminary technical inventory. This is not a
complete legal clearance of every historical source or a guarantee about all
future combinations. The independent operating-system dependencies retain their
own licenses. Do not copy or repackage them without reviewing their applicable
notices and obligations separately.
