# Source provenance and release preparation

RC2-6 is a history-free local preparation snapshot derived from the reviewed
RC2-5 source tree:

- Private engineering source commit: `e66f2b20b21e5f40c82b2db76e2ce507cede62d4`
- Source tree: `7ab98f7a094ad8de1a987a8bc0aa43cc1cb15f29`
- RC2-5 bootstrap SHA-256: `44bc09b2295f810b69dd3075d10ea5611dd52bd696aa62d9f7d7c56795ed063e`

The project maintains its audit and laboratory evidence separately. The public
source draft intentionally excludes historical raw evidence logs, backup
archives, private engineering disposition documents and Git history. It retains
the source required for the fixed runtime, packaging and regression fixtures;
historical root runners are not supported installation entrypoints.

RC2-6 changes are intended to be limited to licensing, public documentation,
package metadata and package-verification tests. The signed runtime source
allowlist is unchanged. The new source and Debian package require their own
commit, checksums, reproducible builds and acceptance; results from RC2-5 do not
automatically certify a different artifact.

The initial source scan found no matches for a limited set of common plaintext
credential formats. It does not establish exhaustive provenance, absence of
secrets in historical archives, or legal ownership. The maintainer has indicated
that the code was developed for this project to the best of their knowledge.
Third-party provenance and any applicable notices must be confirmed before
public distribution. No publisher signature or public release is asserted.
