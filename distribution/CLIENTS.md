# AI client setup - scoped candidate

The portable core has 23 fixed tools and is separate from historical or
incompatible runtime configurations. Do not reuse credentials from another runtime.

| Path | Preceding RC2-5 evidence | Transport |
| --- | --- | --- |
| Direct MCP client | 23-tool catalogue, revoked maintenance and effective NoNewPrivileges verified in Mint LAB | Local stdio |
| Direct SSH MCP client | Host-key pin, forced command and 23-tool catalogue verified in loopback Mint LAB | Private SSH stdio |
| Third-party AI clients, remote tunnel | No RC2-6 live certification established | Client-dependent |

Use this exact local stdio command. `sudo` first selects `tmr32diag`.
`setpriv` then sets the inherited Linux NoNewPrivileges bit and `env -i`
supplies a fixed environment to isolated Python.
```sh
/usr/bin/sudo -n -u tmr32diag -- /usr/bin/setpriv --no-new-privs /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 /usr/bin/python3 -I -B /opt/tmr32-portable/frontend.py
```
The bootstrap installs no sudoers rule. Use `visudo` to review an exact
authorization for each intended caller. Replace `mcpoperator` with the
specific non-root account. Keep the escaped equals signs in sudoers.

```sudoers
mcpoperator ALL=(tmr32diag) NOPASSWD: NOSETENV: /usr/bin/setpriv --no-new-privs /usr/bin/env -i PATH\=/usr/bin\:/bin LC_ALL\=C.UTF-8 /usr/bin/python3 -I -B /opt/tmr32-portable/frontend.py
```

Before reconnecting clients, close old sessions and replace any terminal-manager
rule or forced command permitting direct Python or an unprotected launcher.
Review effective permissions, including group rules. Limit the grant to the
complete command above, with no wildcards or additional commands. Leave Mint's
native rules in place.

Claude Code and Antigravity project-local stdio configuration should invoke
the command and argument list above, not a shell string. Gemini CLI was
connected using the same boundary. Exact client config file locations depend
on the installed version; no untested auto-edit is performed.

LM Studio on another computer uses a dedicated SSH login and key, with the
same exact sudoers entry for that login. Store the key entry under administrator
control. Use an administrator-controlled login shell and startup files, disable
password login for that account, and verify that effective SSH configuration
does not override the forced command or accept client-controlled startup
environment. `restrict` disables forwarding, PTY and user SSH rc. Keep the
SSH endpoint private and verify the host fingerprint independently.

```text
restrict,command="exec /usr/bin/sudo -n -u tmr32diag -- /usr/bin/setpriv --no-new-privs /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 /usr/bin/python3 -I -B /opt/tmr32-portable/frontend.py" ssh-ed25519 <public-key>
```

The forced command has fixed arguments and ignores `SSH_ORIGINAL_COMMAND`.
Example LM Studio mcp.json (replace placeholders with actual local values;
merge existing config rather than overwrite):
```json
{
  "mcpServers": {
    "terminal-manager-r32": {
      "command": "ssh",
      "args": ["-T", "-p", "<private-port>", "-i", "<local-key-path>",
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "<mcp-login>@<private-host>"]
    }
  }
}
```
Do not distribute private keys, SSH known-host entries, host addresses or
production tunnel credentials. A local model's accuracy is not a broker
authorization control. For diagnostic reports, request original units,
unobservable states and exact preview/apply distinction.

ChatGPT generic remote setup is not certified for this portable package.
Reuse only an independently authorized, compatible private/authenticated
transport; do not expose the privileged broker socket or create a new paid
service by default. No general HTTP or public catalog submission claim.
