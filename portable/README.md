# Portable runtime implementation

This tree contains the portable Linux x86-64/systemd implementation and
historical source retained for regression fixtures. The supported distribution
is the RC2-6 bootstrap built using `distribution/build_deb.py` from a verified
committed source tree. Historical LAB runners, predecessor source and direct
provisioning workflows are not supported public installation entrypoints.
Do not execute historical root scripts on a production host.

The supported portable runtime exposes 23 fixed MCP tools. The signed runtime
contains 43 files; the bootstrap builder includes only its explicit allowlist.
Deployment selects an existing local operator, starts revoked, and keeps
optional integrations and transport disabled by default. It neither imports
credentials from incompatible installations nor provisions external services.

For supported installation, configuration, updates, rollback, incident
recovery and removal, use the [operator guide](../distribution/README.md).
See [client setup](../distribution/CLIENTS.md),
[security architecture](../distribution/SECURITY_REVIEW.md) and
[testing and acceptance](../TESTING.md). RC2-6 is an unsigned preparation
candidate and is not approved for production deployment.
