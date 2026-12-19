# Terminal Manager R3.2

Terminal Manager is a Linux administration and diagnostic toolkit with a fixed
23-tool Model Context Protocol (MCP) interface. It separates an unprivileged AI
client from privileged, explicitly authorized local operations.

**RC2-7 — unsigned guided local setup development candidate. Not a production release.**

## Security model

- Fixed diagnostic, maintenance and recipe operations; no arbitrary root shell.
- Unprivileged stdio and private SSH client launchers with Linux NoNewPrivileges.
- Root-custodied signed runtime stages and a separate grant authority.
- Local delegation, revocation generation, receipt preservation and bounded
  broker responses. Maintenance is revoked by default.
- Optional integrations and remote transport are initially disabled.

The portable x86-64 distribution is distinct from any historical reference-host
runtime. Ubuntu/Lubuntu and Linux Mint are target environments; actual
acceptance claims are version-specific. Do not install on a production host or
an existing incompatible runtime.

## Build and documentation

Build as a non-root user on a disposable Linux build host from a verified,
committed source tree:

```sh
python3 -B distribution/build_deb.py "$HOME/terminal-manager-r32_3.2~rc2-7_amd64.deb"
```

Authenticate the exact package before any privileged installation. A matching
digest alone does not establish publisher identity. Follow the [operator guide](distribution/README.md)
and [client setup](distribution/CLIENTS.md); do not use historical root LAB
scripts as installation entrypoints.

- [Guided local setup](distribution/SETUP.md) (terminal wizard, Linux only)
- [Security policy](SECURITY.md) and [security architecture](distribution/SECURITY_REVIEW.md)
- [Testing and acceptance](TESTING.md)
- [Source provenance](PROVENANCE.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

## License

Copyright (C) 2026 AntonioR6S. The original project is licensed under the GNU
General Public License, version 3 only (`GPL-3.0-only`). See [LICENSE](LICENSE)
and [copyright information](COPYRIGHT.md).
