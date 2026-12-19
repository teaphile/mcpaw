# Operations: rotation, monitoring, updates, incident response

## Daily commands

```bash
mcp-anywhere status                # service, port, masked token, URL, access summary
mcp-anywhere doctor                # ~30 checks with hints
mcp-anywhere doctor --json         # machine-readable
mcp-anywhere doctor --strict       # also exits 1 on WARN
mcp-anywhere logs -n 100           # service.log + tunnel.log + audit.log tails
mcp-anywhere access show           # exact tool matrix and limits
mcp-anywhere up --foreground       # foreground troubleshooting
mcp-anywhere down / restart
```

`doctor` checks Python/dependencies, config and token permissions, loopback
binding, port/process/service state, tunnel binaries and URL validity, host
guard, body/rate limits, proxy trust, audit, path jail, shell exposure,
approvals, command policy and free disk. Exit codes: `0` healthy, `1` failure
(or a warning with `--strict`), `2` configuration error.

## Logs

| File | Contents |
| --- | --- |
| `<data>/logs/service.log` | stdout/stderr of the service process |
| `<data>/logs/tunnel.log` | tunnel client output (URL discovery reads this) |
| `<data>/logs/audit.log` | structured JSONL: tool calls, auth, security, config, approvals |

Audit entries are single-line JSON with `ts`, `epoch`, `pid`, `event` and
redacted fields. Example queries:

```bash
AUDIT="$(mcp-anywhere config path | awk '/logs/{print $2}')/audit.log"
jq 'select(.status=="error")' "$AUDIT"
jq 'select(.event=="auth" and .status=="failed")' "$AUDIT"
jq 'select(.tool=="run_command") | {ts,actor,args,status,duration_ms}' "$AUDIT"
jq 'select(.event=="config")' "$AUDIT"
```

The file is `0600` and rotates at `audit.max_bytes` (10 MiB by default),
keeping `audit.backups` (3) numbered copies. Ship it to your SIEM if the
machine matters. **Audit is not tamper-proof against the local OS user**; a
dedicated account and external log forwarding are needed for that.

## Token rotation

```bash
mcp-anywhere token --rotate
# prints the new token and the new MCP URL
# update every connector / client, then:
mcp-anywhere restart
mcp-anywhere doctor
```

`--rotate` revokes **every** previous token (primary and secondary) and writes
the new primary token into the legacy `token` file for external tooling. There
is no grace period. Rotation does not undo actions already taken.

Create scoped, short-lived credentials for secondary clients instead of
sharing the primary URL:

```bash
mcp-anywhere token --create analyst --scope read --ttl 3600
mcp-anywhere token --list
mcp-anywhere token --revoke t_ab12cd
```

## Changing access safely

```bash
mcp-anywhere access show
mcp-anywhere access shell off                 # biggest risk reduction
mcp-anywhere access approvals sensitive
mcp-anywhere access policy allowlist
mcp-anywhere access allow-command "git status"
mcp-anywhere access root add ~/projects
mcp-anywhere access rate 60
mcp-anywhere restart
mcp-anywhere access show                     # verify
mcp-anywhere doctor --strict
```

Every `access` / `config set` change is validated, written atomically and
audited as a `config` event. Running servers pick up changes on restart.
Profiles are applied explicitly; manual changes mark the profile `custom` so
they are never silently overwritten.

## Human approvals

```bash
mcp-anywhere approvals              # pending calls with sanitised arguments
mcp-anywhere approvals --json
mcp-anywhere approve a_1a2b3c4d
mcp-anywhere deny --all
mcp-anywhere approvals --cleanup    # remove stale decision files
```

Pending calls block until approved, denied or timed out. On server shutdown
all pending requests are denied so no worker stays blocked. A local process as
the same user can write a decision file directly - approvals are a control
against **remote** callers, not a privilege boundary.

## Updates

```bash
# Linux / macOS - re-run the same installer; config and tokens are preserved
curl -fsSL https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh | bash

# Windows
irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1 | iex

# From a checkout / pip install
python -m pip install --upgrade "mcp-anywhere @ git+https://github.com/teaphile/mcpaw"
mcp-anywhere restart
mcp-anywhere doctor --strict
```

For managed fleets, pin `MCP_ANYWHERE_VERSION` plus
`MCP_ANYWHERE_SHA256`, `MCP_UV_SHA256`, `MCP_CLOUDFLARED_SHA256` and
`MCP_NGROK_SHA256`. Re-running the installer replaces the service unit but
never deletes your workspace files.

## Backup / restore

Back up (securely - it contains the plaintext recovery token):

- `<config>/config.json`
- `<config>/tokens.json` and legacy `<config>/token`
- `<data>/ngrok.yml` if present
- optionally `<data>/approvals/` and `<data>/logs/`

Restore into the same private directories with `0600` / `0700` permissions,
then `mcp-anywhere restart`. If you are restoring after a suspected leak,
rotate instead of reusing the old token.

## Incident response

If a URL was pasted publicly, a connector was compromised, or the audit log
shows unexpected calls:

1. **Stop access:** `mcp-anywhere down` (and disable the tunnel in its control
   plane if possible).
2. **Rotate:** `mcp-anywhere token --rotate`; update or delete every connector.
3. **Contain capability:** `mcp-anywhere access profile readonly`,
   `access shell off`, `access policy allowlist`.
4. **Review:** `jq 'select(.event=="tool_call")' audit.log`, plus
   `service.log` / `tunnel.log`. Look for `auth.failed`, `invalid_host`,
   `quota_exceeded`, `approval` events and unexpected `actor` values.
5. **Assume actions already happened.** Rotation does not undo writes,
   deletions, command execution or exfiltration. Inspect the affected paths,
   shell history, cron/systemd units, SSH keys and cloud credentials.
6. **If the host may be compromised:** rebuild from known-good media, rotate
   every credential that was reachable by the OS user, and report privately
   per [SECURITY.md](../SECURITY.md). Do not simply reinstall MCPANYWHERE.
7. **Restart hardened:** `mcp-anywhere doctor --strict`, then `restart`, then
   re-enable only the capabilities you actually need.

## Removal

```bash
mcp-anywhere uninstall              # service only; config/token kept
mcp-anywhere uninstall --purge      # service + config + tokens + logs + data
# or, if the venv is gone:
bash scripts/uninstall.sh
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

Only files with the `managed-by-mcp-anywhere-v1` marker (or the unpublished
development `v2` marker) are removed from the OS service manager. Your
`~/mcp-anywhere-workspace` files are **never** deleted by the uninstaller.
