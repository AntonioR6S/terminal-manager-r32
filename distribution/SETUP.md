# RC2-7 guided local setup — development candidate

This is a non-production Linux candidate, not an accepted Windows installer.
The bootstrap remains inert. Before installing it, authenticate the publisher's
public-key fingerprint through an independently trusted channel, verify the
signed release manifest and exact package using trusted operating system tools,
and protect the verified file against replacement. No program downloaded beside
its own untrusted key can solve first-contact authentication by itself. Use a
disposable compatible laboratory host. Do not install an unsigned development
build on a production host.

After authenticated bootstrap installation, choose **Terminal Manager R3.2
Setup** from the desktop application menu, or run `tmr32-setup` as the ordinary
local user. The desktop entry opens a terminal, not a graphical installer.
`tmr32-setup --check` only runs the unprivileged compatibility preflight.

The wizard guides preflight, new signed stage creation, plan, installation,
status/report, managed local client access, revocation and runtime-only
uninstall/reinstall. It does not answer the original administrator's TTY digest
confirmation, provide a password, or change the protected runtime, grants,
maintenance policy or transport by default. Keep the printed stage slot for
lifecycle operations. An abandoned or failed stage is retained for review; do
not automatically retry or delete state. If interrupted after a root operation,
review the original CLI status and recovery guide before repeating an action.

## Local MCP onboarding

Option 5 displays the exact root-reviewed sudoers rule for the verified installed
stage's chosen operator account. After separate local consent, the root helper
may create **only** `/etc/sudoers.d/tmr32-product-client`, exclusively, with its
fixed launcher arguments, validated by `visudo`. It refuses an unexpected rule,
never overwrites another sudoers file, and does not change pre-existing sudo
rules. The rule does not confer an arbitrary shell, administrator CLI or
general Python permission. A user who already has admin rights may have other
permissions; a successful MCP probe is not a sudo policy audit. Onboarding
does not enable maintenance or recipe delegation, or any transport.

The wizard tests actual local stdio initialization, fixed catalog and portable
status, then prints a client configuration template. The user must explicitly
import or merge it using a compatible local client. Client-specific config
formats, graphical client auto-configuration and remote AI transport are not
accepted here. See CLIENTS.md. Revoking the managed rule removes only our exact
file, not other rules or existing live client sessions. Revoke maintenance
separately. Runtime-only uninstall in the wizard requests managed-rule removal
first; direct CLI uninstall does not manage existing sudoers rules.

## Quick guide (Italiano)

1. Verifica prima la provenienza e la firma del pacchetto tramite canale fidato.
2. Installa il pacchetto verificato con il gestore pacchetti del sistema.
3. Apri **Configurazione Terminal Manager R3.2** dal menu applicazioni.
4. Scegli compatibilità, installazione, diagnosi oppure collegamento IA locale.
5. Leggi il piano e autorizza personalmente le conferme amministrative TTY;
   non comunicare la password all'assistente IA. Conserva lo slot indicato.
6. La manutenzione resta revocata e la rete remota non viene configurata.
   Il wizard mostra un esempio JSON da importare nel client compatibile.

This development candidate still requires offline regression tests, an exact
reproducible build, fresh real VM lifecycle and local client/security testing,
and publisher review before any release. A terminal menu is an interim UX;
full graphical onboarding and independently authenticated first-install UX
remain separate acceptance work.
