# Security architecture and acceptance limits

RC2-6 is an unsigned open-source preparation candidate derived from RC2-5.
The supported portable runtime exposes 23 fixed MCP tools. Root and the
authenticated publisher are trusted; AI inputs, remote peers, operator UID,
other local users and the diagnostic service identity are untrusted with
respect to privileged broker authorization. A same-UID process is not isolated
by ordinary owner-only permissions.

## Boundaries

- The bootstrap is built from committed source blobs using a fixed allowlist.
  The package itself does not activate a runtime or distribute credentials.
- The root administrator controls distinct stage and grant signing keys. The
  signed stage binds 43 runtime files and the selected local operator profile.
  A local TTY confirmation binds the exact target manifest digest.
- Fixed operations are checked against the local policy and broker schemas.
  Delegation is revoked by default. Revocation invalidates unconsumed previews,
  grants and approvals by generation, but cannot undo committed effects.
- Supported client launchers use the dedicated diagnostic account, isolated
  Python execution, a minimal environment and Linux NoNewPrivileges. Native
  units apply their own process restrictions. No guarantee is made for an
  independent process that bypasses these launchers or shares the service UID.
- No arbitrary root shell, broad passwordless sudo rule, or public HTTP broker
  endpoint is part of the supported distribution. Keep SSH private and enforce
  the exact command, host-key verification and forwarding restrictions.
- Receipts are retained across signed same-schema update and rollback. Unknown
  outcomes require local assessment and explicit cold-recovery attestation;
  archiving preserves evidence, does not reclaim database space, and does not
  certify the success of an operation. Uncertain grant-key rotation or mixed
  installed bytes remain blocked pending supervised recovery.
- Optional integrations and transport are disabled by default; their individual
  configuration and live acceptance are separate. A reachable HTTP frontend
  does not prove authenticated Home Assistant API or guest health.

## Evidence and remaining gates

RC2-5 passed 130 fixture tests in a scoped disposable Ubuntu WSL campaign,
reproducible package construction, and live Linux Mint LAB update/rollback/
update, fixed CLI and MCP checks, client privilege-boundary checks, systemd
history sampling and private loopback SSH. This is not exhaustive security
certification or acceptance of every optional integration. No general
interrupted-power recovery guarantee or arbitrary same-UID isolation is made.

RC2-6 changes licensing, public documentation, package metadata and package
verification tests only. It must complete its own build and acceptance gates.
A package digest alone does not establish publisher authenticity. Public
source provenance review, publisher authentication, fresh installation and
final release sign-off remain open. See [SECURITY.md](../SECURITY.md),
[TESTING.md](../TESTING.md), and the [operator guide](README.md).
