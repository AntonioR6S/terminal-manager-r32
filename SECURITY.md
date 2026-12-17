# Security policy

## Release status

RC2-6 is an unsigned open-source preparation candidate. Do not use it as an
approved production release. The privileged runtime must be installed only
from an authenticated package and a locally reviewed signed stage. A matching
package digest alone does not establish publisher authenticity.

## Reporting a vulnerability

Please report security issues privately to the maintainer, using private
vulnerability reporting on the eventual public repository once that channel
has been configured. Do not publish operational exploit details, logs containing
host identifiers, credentials, private keys, signed grants, or personal data in
public issues. Include the version and exact commit or package digest, a minimal
description of the affected trust boundary, and a reproducible test in a
disposable environment without secrets.

Before public release, the maintainer must confirm the private disclosure channel
and the authenticated publisher-key distribution process. No response-time
commitment or existing private reporting endpoint is claimed by this draft.

## Supported scope

Only the portable 23-tool implementation is in scope. The historical laboratory
and predecessor code exists to support regression tests; it is not an alternate
installation or remote-administration interface. Never run old root LAB scripts
from an untrusted or operator-writable checkout.

The default runtime is revoked; no arbitrary root shell is provided. Optional
transport and integrations are disabled unless explicitly configured and
accepted. See [the operator guide](distribution/README.md) and
[security architecture](distribution/SECURITY_REVIEW.md) for the trust model
and limitations.
