# Terminal Manager R3.2 - Distribution RC2-7 (unsigned guided setup development candidate)

RC2-7 adds a guided local terminal setup and explicitly consented MCP onboarding to the published RC2-6 baseline. The
portable 23-tool MCP contract and fixed broker effects are unchanged. This is
not a stable or authenticated release; do not install on a production host or
an existing incompatible runtime. Historical laboratory source supports
regression tests only and is not included in the distributed bootstrap.

## Build and trust boundary

From the reviewed, committed source tree on a disposable Linux build host:

```sh
python3 -B distribution/build_deb.py "$HOME/terminal-manager-r32_3.2~rc2-7_amd64.deb"
```

The builder uses a fixed allowlist and committed blobs, not the dirty working
tree. The bootstrap includes no maintainer scripts, service activation, private
keys or historical root lab runners. The package digest alone is not publisher
authentication; authenticate the package before granting root install consent.
RC2-6 completed its scoped build, testing and Mint lifecycle campaign. RC2-7 has a new source and
package identity, and must complete its own reproducible build, test and fresh
LAB acceptance gates. Publisher signing and final provenance review remain
open. No new cloud service is required.

The bootstrap installs root-owned tools under `/usr/lib/terminal-manager-r32`,
`/usr/bin/tmr32` and documentation. Runtime deployment is separate. All stage
and grant private keys and signed stages are in root-only custody under
`/var/lib/tmr32-distribution` (0700; private files 0600). Stage and grant keys
are distinct Ed25519 keys. The root administrator selects an existing local
operator account; no caller-supplied payload directory, trust key, private key,
operator IDs or optional profile are accepted. Root composes exactly 43 files
from the authenticated, root-owned bootstrap. An initial install or forward
update verifies the exact current bootstrap bytes, and the TTY confirmation
binds the manifest digest shown to the administrator. The trusted administrator
is not an adversary constrained by sudo. Never grant unrestricted passwordless
sudo or a sudo rule for the administrative CLI. The AI uses only the fixed
frontend as `tmr32diag` (see CLIENTS.md).

For the guided terminal menu and separately consented local client rule, see [SETUP.md](SETUP.md).
The manual CLI below remains available; no graphical or Windows installer is included.

## Candidate workflow (disposable LAB only; RC2-7 acceptance pending)

```sh
sudo apt install ./terminal-manager-r32_3.2~rc2-7_amd64.deb
tmr32 preflight
sudo tmr32 prepare base --operator "$USER"
sudo tmr32 plan base
sudo tmr32 install base
sudo tmr32 status
sudo tmr32 report > "$HOME/tmr32-report.json"
```

`prepare` is root-controlled and uses a named slot, not a filesystem path.
Stage slots are immutable, short lowercase names. The root-owned source and
profile are authenticated by the local stage authority; the grant verification
key has a separate private key. Initial scope: Ubuntu/Lubuntu 26.04, Mint 22.3
Zena/Noble, x86-64/systemd, null VM/monitor/Chrome/APT policy profile. Optional
integrations remain staged but disabled; do not treat them as live accepted.
The initial runtime starts revoked. No automatic remote transport setup.

```sh
sudo tmr32 configure status
sudo tmr32 configure enable --allow-recipes
sudo tmr32 configure revoke
```

Ordinary APT maintenance and recipes retain explicit standing delegation, not
per-operation signatures. `--allow-upgrade` is a separate standing opt-in.
`--local-confirmation` enables root TTY approval of a prepared sensitive
operation (`sudo tmr32 approve <nonce>`). Alternatively `sudo tmr32 grant
<nonce>` issues a single root-signed, short-lived fixed-action grant after
local TTY review; the key never leaves root custody. The grant/signature are
returned to the administrator for the matching prepared MCP request. Neither
interface authorizes arbitrary commands. Revocation invalidates unconsumed
previews, grants and approvals across re-enable. The policy lock defines the
committed dispatch boundary; an effect already committed/in flight is not
cancelled. Revoke remains available through trusted bootstrap code even when
runtime verification fails.

`status` and `report` use fixed read-only MCP calls. Observations may be
incomplete; report data stays local unless the administrator shares it.

## Local recovery, receipts and key rotation

After examining a known failed or postcheck-failed job and its real effects,
revoke delegation, then `sudo tmr32 ack-failure <nonce>`. This requires root TTY
attestation, preserves the exact original receipt and does not claim success
or automatically repair partial effects. Running/unknown outcomes cannot be
cleared through this command. For unknown terminal receipts see cold recovery below. Use the existing specific reboot-inhibitor
acknowledgment only through the installed root policy implementation.

With delegation revoked, `sudo tmr32 archive` moves up to 2,000 terminal
receipts older than 24 hours to an archive table atomically, retaining nonce,
plan, result, dispatch timestamp and any approval. Archived status remains
queryable. It does not erase evidence or reduce the database's total disk size.
Archive capacity is operator-managed; no unbounded automatic deletion policy.

`sudo tmr32 rotate-grant base rotated` is a local TTY key replacement; it
revokes delegation, prepares an exact two-file rotation, verifies the old
installation, stops/switches/restarts through the existing lifecycle and
retires the old grant key and its stages. Successful rotation remains revoked.
If interrupted, normal administration holds pending rotation; retry the same
slots if the old runtime is intact or a completion marker exists. Before any switch, cancel with `sudo tmr32 abort-rotation base rotated`:
requires the entire old runtime and old grant key, no completion marker and
local digest-bound TTY confirmation. It leaves delegation revoked and retains
the now unusable target stage (choose a different unused target next time).
The abort command revokes delegation before checking the intent or prompting;
a missing intent, wrong slots or declined confirmation also leave delegation
revoked. It never clears ledger entries. If the exact new runtime is already present
but the completion marker is missing, retry the same rotation: the bootstrap
checks all installed bytes, the ledger and revoked broker health, then records
completion without reapplying the switch. If the socket is inactive after
an interruption, review the installation and ledger before restoring the
socket as a local administrator; never re-enable delegation during recovery.
Mixed/unverified bytes or a corrupt intent/marker remain HOLD. Do not edit
manifests, generate replacement keys or guess which file to overwrite; preserve
all root-owned evidence and use a verified LAB snapshot or trusted supervised
reprovision/recovery. No general power-loss recovery guarantee. An interruption
before the intent was stored can leave an unused target slot: use a new name
only after confirming no pending intent and intact old runtime. Stage-authority compromise is a separate root-trust incident
requiring trusted reprovisioning. No automatic stage-key rotation is claimed.

### Cold recovery for interrupted effects (N-4)

Never acknowledge a job merely because the broker failed or restarted. An
administrator must assess the actual effect, not just its receipt. First run
`sudo tmr32 configure revoke`. Record the nonce, fixed action, existing receipt,
logs and system state locally; no retry or grant. Disconnect MCP clients.
Complete a clean local reboot after the incident (only after any live package
transaction or other effect has safely finished; do not force a reboot).
On restart, permit one read-only `sudo tmr32 status` so the broker reconciles
interrupted `running`/`reboot_dispatched` receipts. Inspect the affected action
independently: package manager locks and `sudo dpkg --audit` for APT actions,
actual service state/journal for service actions, and external work if any.
Resolve partial effects under local administrator control, not by replaying the
nonce. If the effect cannot be assessed or the system is unsafe, remain HOLD.

With all clients disconnected and delegation still revoked, stop the optional
transport, then socket and broker, from a local TTY:

```sh
sudo systemctl stop tmr32-portable.service
sudo systemctl stop tmr32-a5-maintenance.socket
sudo systemctl stop tmr32-a5-maintenance.service
sudo tmr32 ack-unknown <nonce>
```

This explicit local-only command accepts only `unknown_after_restart` or
`unknown_or_failed`, refuses active/pending units and any running/reboot-pending
receipt, and verifies a changed boot ID where the original receipt carries one.
New reservations retain their boot ID. An older receipt without a boot ID
requires the same administrator attestation; it is not machine-verifiable.
The administrator must affirm the cold reboot and completed review by typing the
nonce-bound phrase. The original state/result and dispatch metadata remain
available; the new state `unknown_acknowledged` never certifies success. The
command does not repair or undo effects, start services or restore delegation.
If successful, start the socket, check `sudo tmr32 status` with delegation still
revoked, and restore only previously intended transport separately. Never
acknowledge a live running or reboot-dispatched job. No manual SQL edits. If
acknowledgment is refused, preserve the evidence and remain revoked. This
procedure requires real systemd/LAB acceptance; fixture tests are not proof of
a successful physical recovery.

### Interrupted first key creation (N-6)

If only one initial key was created, keep the vault root-only and HOLD. Only
when a local administrator has established that no runtime, service/unit,
receipt, policy, transport, or signed stage exists (including retained state
from an earlier installation), may the initial, incomplete vault be moved to
a new root-only quarantine path on the same filesystem and `tmr32 prepare`
retried. Preserve it; do not replace an individual key. If any stage, runtime
or retained state exists, no reset is supported: preserve the entire vault and
recover from a trusted snapshot or supervised reprovisioning. Never copy
private keys into reports or the repository.

### Publisher authentication (release gate)

Use a trusted local publisher machine with OpenSSL (already a prerequisite),
not an AI service, shared LAB snapshot or the reference Mini PC. Only the owner
controls the encrypted publisher key. This key is independent of stage/grant
keys. Create it once outside Git with restricted permissions:

```sh
umask 077
mkdir -m 700 "$HOME/tmr32-publisher"
openssl genpkey -algorithm ED25519 -aes-256-cbc -out "$HOME/tmr32-publisher/private.pem"
openssl pkey -in "$HOME/tmr32-publisher/private.pem" -pubout -out "$HOME/tmr32-publisher/public.pem"
openssl pkey -pubin -in "$HOME/tmr32-publisher/public.pem" -outform DER | sha256sum
```

Independently convey/pin that SHA-256 public-key fingerprint via a trusted
channel; a public key beside an untrusted package is not authentication.
After verifying the actual source tree, building from its real committed
source, checking package hashes and completing LAB acceptance for those exact
bytes, sign the exact distributable (do not sign an unverified replacement):

```sh
openssl pkeyutl -sign -inkey "$HOME/tmr32-publisher/private.pem" -rawin -in terminal-manager-r32_3.2~rc2-7_amd64.deb -out terminal-manager-r32_3.2~rc2-7_amd64.deb.sig
```

Before installing or publishing, compare the public-key DER SHA-256 fingerprint
with the independently trusted value, then require a successful signature check:

```sh
openssl pkey -pubin -in publisher-public.pem -outform DER | sha256sum
openssl pkeyutl -verify -pubin -inkey publisher-public.pem -rawin -in terminal-manager-r32_3.2~rc2-7_amd64.deb -sigfile terminal-manager-r32_3.2~rc2-7_amd64.deb.sig
```

Abort on fingerprint mismatch or nonzero verification exit status. Preserve
the verified package bytes against replacement between verification and root
installation. Distribute only the public key, signature and exact package;
never export the private key. The detached signature is not automatic APT
repository signing. A locally generated test key is not publisher provenance.
The owner must establish the actual trusted key and signature; no production
publisher signature is generated by the candidate build.

## Update, rollback, retirement

After installing a separately authenticated newer RC2-compatible bootstrap,
prepare a new slot with the same operator. `sudo tmr32 update base next` plans;
append `--apply` only after review. `sudo tmr32 rollback next base` similarly
plans a supported reverse transition. The existing strict transition checker
rejects unsupported broker, service or state-contract changes. The special
key-rotation path is limited to its two exact files. RC1-to-RC2 in-place
migration and rollback to RC1 are not supported. RC2-2 was never accepted for
deployment; use a clean existing LAB snapshot for RC2-3, not an in-place
transition of the state-bearing broker. Old grant-key stages cannot
be loaded after rotation. A `.deb` update alone does not change the runtime.
RC2-4 corrects LAB-01 (dpkg could not locate ldconfig/start-stop-daemon under
its fixed PATH). The transition checker admits only the exact old/new SHA-256
pair for `broker/maintenance_policy.py`, with all other runtime bytes and the
null optional/APT profile unchanged. Reverse transition is supported for LAB
rollback testing, but restores the known dpkg defect; keep delegation revoked
and return to the corrected stage. Acknowledge reviewed failed receipts before
attempting a transition. Never patch installed runtime files manually.
RC2-5 applies NoNewPrivileges to local and SSH client launches, `status`,
`report`, the runtime health check and the portable transport wrapper. The
systemd transport and history sampler already set it. Mint's native sudoers
rules still match the diagnostic identity. The bit is inherited by descendants
and prevents privilege gains through exec. Other logins and processes of the
same UID have their own launch context, and access already held is unaffected.

The only changed signed file for RC2-4 to RC2-5 is `frontend/mcp-frontend`.
RC2-6 and RC2-7 leave the signed runtime source unchanged.
Update and rollback require its exact SHA-256 pair, the pinned common runtime,
and the same signed null-optional/APT profile and grant key. The GUI unit's
operator binding is checked when hashing the common runtime. Keep the RC2-5
bootstrap and exact client permissions when testing runtime rollback. The older
wrapper relies on the systemd transport's NoNewPrivileges setting. Close clients
before either switch and follow the permission migration in CLIENTS.md before
reconnecting them.

`sudo tmr32 uninstall <current-slot>` and `sudo tmr32 reinstall <current-slot>`
use exact root-custodied signed stages; retain account, recipes, history,
receipts and transport configuration. Unknown effects prevent unsafe runtime
removal, and RC2 revokes before refusing such a removal. Bootstrap dpkg removal
is separate and does not remove a provisioned runtime. Do not remove the
bootstrap before retiring the runtime. Never run old root LAB scripts from an
operator-writable checkout.

## Release gates

Offline tests and package inspection are not live VM acceptance. Independent
incremental review must cover the new trust/custody paths, rotation and
revocation boundaries, state schema and archive, broker framing and optional
GUI response handling. Four bounded shared connection slots and pre-preview
capacity checks mitigate availability risks, but a client sharing the service
UID can still contend for slots. Optional GUI/VM behavior needs physical
validation if enabled; same-UID GUI agent responses are not independent
attestation. Finish one existing clean LAB lifecycle, preserve the original
Mini PC, and authenticate/sign the final distributable before publication.

The RC2-2/RC2-3 VM diagnostic probes only the fixed public frontend path `/`,
never the protected `/api/` anonymously. It returns HTTP response status and
`ha_http_reachable`; `ha_api_reachable` is null (not tested), and authenticated
health is false until a separate authenticated client verifies it. This is
reachability, not attestation; a 3xx, 4xx or 5xx response is not a healthy HA.
No credentials, redirect following or new remote transport are added.
