# Troubleshooting

Start here:

```bash
mcp-anywhere doctor
mcp-anywhere doctor --json
mcp-anywhere status
mcp-anywhere logs -n 100
mcp-anywhere access show
mcp-anywhere config show
```

`doctor` prints `OK`, `WARN` or `FAIL` with a hint for every condition.
`--json` is useful in bug reports (it contains no token, but check hints for a
pasted URL). `--strict` also fails on warnings.

## Installation

| Symptom | Cause / fix |
| --- | --- |
| `curl: command not found`, `tar` missing | install them, or install from a checkout with `pip install -e .` |
| `could not create a virtualenv` | Python 3.10+ is required; `uv` tries to download 3.12. Check disk space and proxy settings |
| `package installation failed` | network/proxy or an old `pip`; re-run with a pinned `MCP_ANYWHERE_VERSION` and `MCP_ANYWHERE_SHA256` |
| checksum mismatch | wrong archive or wrong `MCP_*_SHA256`; download again and verify the published digest |
| `port 8000 is in use by another program` | `mcp-anywhere down`, or reinstall with `--port 8123` |
| no URL after 180 s | `mcp-anywhere logs`, `doctor`, firewall, tunnel credentials; increase `--wait 300` |
| installer asked for `YES` unexpectedly | `--full-access` requires explicit risk acceptance; pass `--yes` only if you understand it |
| PowerShell parameters ignored when piped to `iex` | use `& ([scriptblock]::Create((irm .../install.ps1))) -Manual` or run a downloaded file with `-File` |
| Windows execution policy blocks the script | `powershell -ExecutionPolicy Bypass -File .\install.ps1` |

## Service / process

| Symptom | Cause / fix |
| --- | --- |
| service not running after reboot | `systemctl --user status mcp-anywhere`; `loginctl show-user "$USER" -p Linger`; enable linger or use the cron fallback |
| `no service installed` on `restart` | reinstall without `--no-service`; or start manually with `mcp-anywhere up` |
| macOS LaunchAgent not loading | `launchctl list \| grep mcpanywhere`, check `~/Library/LaunchAgents/com.mcpanywhere.agent.plist`, `launchctl load -w <plist>` |
| Windows task does not start | Task Scheduler -> `mcp-anywhere` -> Run; check `<data>\logs\service.log` and that `pythonw.exe` exists |
| `! not signalling pid ...` | state held a PID that no longer belongs to MCPANYWHERE; safe guard - `mcp-anywhere down` clears state |
| two instances fighting over the port | `mcp-anywhere down`, remove any manually started `up --foreground`, then `restart` |
| config reset unexpectedly | a corrupt `config.json` was moved to `config.json.invalid` and defaults were used; inspect the `.invalid` file |

## URLs / tunnels

| Symptom | Cause / fix |
| --- | --- |
| no public URL | auto-detect found no stable provider and installed a permanent local-only service; configure Tailscale/ngrok/Cloudflare, or `--tunnel quick` for a temporary demo |
| URL changed after reboot | `quick` tunnel; `mcp-anywhere url` and update the connector, or switch to a stable provider |
| `421 Misdirected Request` | Host not in allowlist: `mcp-anywhere access host <hostname>`, `restart` |
| `403 Forbidden` on a browser request | cross-site `Origin` / `Sec-Fetch-Site`; add the origin with `config set allowed_origins https://app.example.com` or use a desktop client |
| `ngrok` authentication failed | `NGROK_AUTHTOKEN` was not present when the installer ran; re-run it so `<data>/ngrok.yml` is written, or configure ngrok's own config file |
| ChatGPT shows an HTML interstitial | free ngrok browser interstitial; use a reserved domain or another provider |
| tunnel binary download failed | proxy blocks GitHub/Equinox; place `cloudflared`/`ngrok` on `PATH` manually |
| `! ignoring invalid state URL` | `state.json` contained a malformed URL; it was ignored and loopback used. Restart the tunnel |

## Authentication / clients

| Symptom | Cause / fix |
| --- | --- |
| `404` from `/mcp` | wrong/missing token, or Bearer used while `auth.allow_bearer=false`; `mcp-anywhere url`, `token --show` |
| `429 Too Many Requests` | rate limit or auth-failure lockout; wait 60 s, check `logs/audit.log` for `auth.failed`, adjust `access rate` |
| `413` | request body exceeded `max_body_bytes` (4 MiB); split the write or raise the limit deliberately |
| `406` on a plain `GET /mcp` | expected - MCP clients send specific `Accept` / `Content-Type` headers. Use an MCP client, not a browser |
| ChatGPT cannot connect | see [chatgpt.md](chatgpt.md); verify the URL is public, the token is current, and approvals are `off` |
| `tools/list` shows a tool that returns `scope_denied` | unexpected: discovery should be filtered. `restart`, then `mcp-anywhere token --sync-scopes` and check for an explicit `*` scope |
| `tool_disabled` / tool missing from `tools/list` | server policy; `access show`, `access grant <tool>`, `access shell on`, `restart` |
| `shell_disabled` | `allow_shell=false` or `read_only=true`; `access shell on` and `access readonly off`, `restart` |
| `read_only` error | `access readonly off`, `restart` |
| `quota_exceeded` | hourly cap reached; wait for the next hour, `access quota 0`, or raise it |
| approval timed out | `mcp-anywhere approvals`, `approve <id>`; remote clients time out while waiting. Use `access approvals off` for unattended automation |

## Files / commands

| Symptom | Cause / fix |
| --- | --- |
| `allowed roots` / `outside the allowed roots` | file tools are jailed; `access root add <path>`, `restart` |
| `self-protected path` | the agent tried to read MCPANYWHERE's own config/token/state/approvals. Always denied by design |
| `Windows device/UNC paths are not allowed` | `resolve_path` refuses device/UNC paths; use a normal absolute path |
| `refused by the catastrophic-command denylist` | intentional; use a narrower command or `access policy off` only on a disposable machine |
| `refused by the command allowlist` | `access allow-command "<prefix>"`, `restart`; check `config show` |
| `too many commands are already running` | `max_concurrent_commands` reached (default 2); wait or raise the limit |
| output truncated | `max_output_chars` / `max_read_bytes`; use `offset`/`max_bytes` or `search_files` |
| command timed out and children remain | report it: the process group is killed on timeout. Include a redacted reproduction in a private advisory if it is a bypass |
| `config set` split a URL incorrectly | origins/host patterns/commands are single values; use a JSON array for several: `config set allowed_origins '["https://a.example","https://b.example"]'` |
| `configuration error: invalid environment variable MCP_...` | fix or unset the variable; `config show` then `config reset` if needed |

## Logs / audit

| Symptom | Cause / fix |
| --- | --- |
| `! audit write failed` | permissions or full disk on `<data>/logs`; check ownership and free space. Tool calls continue - auditing never breaks a tool |
| audit log huge | `config set audit.max_bytes 5242880`, `config set audit.backups 5` |
| secret visible in a log | redaction is pattern-based; rotate the token and report the format privately (without the real secret) |
| `logs` shows nothing | service has not written yet, or `MCP_ANYWHERE_HOME` differs between the service and your shell; `config path` in both contexts |

## Uninstall / reset

```bash
mcp-anywhere down
mcp-anywhere uninstall              # keep config/token
mcp-anywhere uninstall --purge      # remove everything managed
# if the venv is gone:
bash scripts/uninstall.sh
# Windows:
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
```

Only units containing `# managed-by-mcp-anywhere-v1` (or the unpublished
development `v2` marker) are removed. Your
`~/mcp-anywhere-workspace` files are never deleted. To reset configuration but
keep the token: `mcp-anywhere config reset`.

## Still stuck?

Open an issue using the bug template with `mcp-anywhere doctor --json`,
`mcp-anywhere version`, OS, provider and redacted logs. **Remove every
`/t/<token>/` URL first.** Security vulnerabilities go to a private advisory -
see [SECURITY.md](../SECURITY.md) and [SUPPORT.md](../SUPPORT.md).
