# Configuration reference

Config lives at `<config-dir>/config.json` (`0600`, directory `0700`). It is a
plain JSON object merged over `DEFAULTS`; everything is type-checked by
`config.validate_config()` before it reaches a tool. Unknown keys are ignored,
invalid values raise `ConfigError` with a clear message, and a corrupt file is
moved to `config.json.invalid` and replaced with defaults.

```bash
mcp-anywhere config show              # effective, validated configuration
mcp-anywhere config path              # all important paths
mcp-anywhere config set <dotted.key> <value>
mcp-anywhere config reset
```

Precedence: **environment > config file > defaults**. Profiles are applied when
selected (install, setup or `access profile`); any later `config set` /
`access ...` marks the profile `custom` so your changes are never overwritten.
For `config set`, path lists are pathsep-separated, while origins, host
patterns and command strings are single values (they may contain `:`); use a
JSON array to set several.

## Schema

### Server

| Key | Default | Description |
| --- | --- | --- |
| `schema_version` | `1` | internal; set automatically |
| `host` | `127.0.0.1` | bind address. Anything other than loopback is flagged by `doctor` |
| `port` | `8000` | 1-65535 |
| `profile` | `readonly` | `readonly \| balanced \| power \| paranoid \| custom` |
| `log_level` | `warning` | `critical \| error \| warning \| info \| debug` |
| `health_public` | `false` | allow unauthenticated `/health` (returns only `{"status":"ok"}`); keep false unless a monitor needs it |
| `health_detail` | `false` | add name/version/uptime to `/health` |

### Tunnel

| Key | Default | Description |
| --- | --- | --- |
| `tunnel.provider` | `none` | `none \| quick \| cloudflare \| ngrok \| tailscale` |
| `tunnel.domain` | `""` | reserved hostname for ngrok / Cloudflare |
| `tunnel.name` | `""` | named Cloudflare tunnel |

### Authentication

| Key | Default | Description |
| --- | --- | --- |
| `auth.allow_path_token` | `true` | accept `/t/<token>/...` (needed by ChatGPT) |
| `auth.allow_bearer` | `true` | accept `Authorization: Bearer <token>` |
| `auth.min_token_length` | `16` | minimum accepted token length (8-256) |
| `auth.max_failed_per_min` | `30` | auth failures before a 60 s `429` lockout |

At least one of `allow_path_token` / `allow_bearer` must be true.

### Access policy

| Key | Default | Description |
| --- | --- | --- |
| `allowed_roots` | `["~"]` | jail for file tools + command cwd. Fresh installs replace `~` with a dedicated workspace. `[]` = unrestricted (explicit opt-in only) |
| `denied_roots` | `["~/.ssh","~/.aws","~/.gnupg","~/.kube","~/.docker"]` | checked before allowed roots; `~` and `$VAR` expand |
| `deny_dangerous` | `true` | enable the catastrophic-command denylist |
| `allow_shell` | `false` | **`false` is the only real confinement**; opt in with `access shell on` |
| `read_only` | `true` | disables every destructive tool and forces `allow_shell=false` |
| `tools.allow` | `[]` | non-empty = whitelist of tool names |
| `tools.deny` | `["delete_path","copy_path","move_path"]` | disabled tool names |
| `command_policy.mode` | `denylist` | `off \| denylist \| allowlist` |
| `command_policy.allow` | `[]` | allowed command prefixes (allowlist mode) |
| `command_policy.deny` | `[]` | extra literal substrings to refuse |
| `approvals.mode` | `sensitive` | `off \| sensitive \| all`; writes/exec wait for a human by default |
| `approvals.timeout` | `120` | seconds to wait for a human (5-3600) |
| `approvals.tools` | destructive tools + `run_argv` | extra restriction for `sensitive` mode |
| `execution.backend` | `auto` | `auto \| bwrap \| unsafe-direct` for `run_argv` and `run_command`; `auto` fails closed when bubblewrap is unavailable (no silent downgrade) |
| `execution.allow_unsafe` | `false` | explicit opt-in required before `unsafe-direct` may be selected |
| `quota.max_calls_per_hour` | `0` | tool-call quota, `0` = unlimited. Per-process, resets on restart |

### Limits

| Key | Default | Range |
| --- | --- | --- |
| `max_read_bytes` | `5242880` (5 MiB) | 1 - 512 MiB |
| `max_write_bytes` | `20971520` (20 MiB) | 1 - 512 MiB |
| `max_output_chars` | `200000` | 100 - 10,000,000 |
| `max_list_entries` | `2000` | 1 - 100,000 |
| `max_search_results` | `200` | 1 - 10,000 |
| `max_body_bytes` | `4194304` (4 MiB) | 1 KiB - 256 MiB |
| `command_timeout` | `60` s | 1 - 3600 |
| `max_command_timeout` | `600` s | 1 - 86400 (auto-raised to `command_timeout`) |
| `max_concurrent_commands` | `2` | 1 - 64 |

### Network guards

| Key | Default | Description |
| --- | --- | --- |
| `rate_limit_per_min` | `240` | token bucket per client |
| `rate_limit_trust_proxy_headers` | `false` | trust `X-Forwarded-For` / `cf-connecting-ip` / `x-real-ip` **only from a loopback peer** |
| `rate_limit_trusted_hops` | `1` | which XFF element to use (1 = rightmost) |
| `rate_limit_max_keys` | `8192` | bounded bucket table |
| `allowed_hosts` | `[]` | extra Host patterns; exact, `host:*`, `*.domain`, or bracketed IPv6 literal |
| `allowed_origins` | `[]` | extra allowed `Origin` values; validated bare `http(s)://host[:port]` |

Always-allowed hosts: loopback, `127.0.0.1:*`, `localhost:*`, `[::1]:*`, the
configured tunnel domain, and provider patterns (`*.trycloudflare.com`,
`*.ngrok-free.app`, `*.ts.net`). The live tunnel hostname is added at runtime.
`allowed_hosts` patterns are validated; bracketed IPv6 literals such as
`[2001:db8::1]:*` are accepted. `allowed_origins` must be a bare origin with
no path, query, fragment or credentials; use a JSON array with
`config set` to supply several.

### Audit

| Key | Default | Description |
| --- | --- | --- |
| `audit.enabled` | `true` | structured JSONL audit |
| `audit.max_bytes` | `10485760` (10 MiB) | rotate above this size |
| `audit.backups` | `3` | number of rotated files to keep |

## Environment variables

| Variable | Maps to |
| --- | --- |
| `MCP_ANYWHERE_HOME` | data/venv/logs/state directory |
| `MCP_ANYWHERE_CONFIG_DIR` | config + token directory |
| `MCP_ANYWHERE_REPO` | `owner/repo` for installer source and unit `Documentation=` |
| `MCP_ANYWHERE_BRANCH` / `MCP_ANYWHERE_VERSION` | installer source ref |
| `MCP_ANYWHERE_SHA256` / `MCP_UV_SHA256` | installer archive checksums |
| `MCP_CLOUDFLARED_SHA256` / `MCP_NGROK_SHA256` | tunnel binary checksums |
| `MCP_HOST` | `host` |
| `MCP_PORT` | `port` |
| `MCP_PROFILE` | `profile` |
| `MCP_TUNNEL` | `tunnel.provider` |
| `MCP_DOMAIN` | `tunnel.domain` |
| `MCP_TUNNEL_NAME` | `tunnel.name` |
| `MCP_ALLOWED_ROOTS` | `allowed_roots` (pathsep-separated) |
| `MCP_DENIED_ROOTS` | `denied_roots` |
| `MCP_DENY_DANGEROUS` | `deny_dangerous` (`1/0`, `true/false`, `yes/no`) |
| `MCP_ALLOW_SHELL` | `allow_shell` |
| `MCP_READ_ONLY` | `read_only` |
| `MCP_APPROVALS` | `approvals.mode` |
| `MCP_APPROVAL_TIMEOUT` | `approvals.timeout` |
| `MCP_COMMAND_POLICY` | `command_policy.mode` |
| `MCP_RATE_LIMIT` | `rate_limit_per_min` |
| `MCP_TRUST_PROXY_HEADERS` | `rate_limit_trust_proxy_headers` |
| `MCP_MAX_BODY_BYTES` | `max_body_bytes` |
| `MCP_LOG_LEVEL` | `log_level` |
| `MCP_HEALTH_PUBLIC` | `health_public` |
| `NGROK_AUTHTOKEN` | ngrok setup only; **scrubbed** from agent shells |
| `NO_COLOR` / `MCP_NO_COLOR` | disable banner colours |

Invalid environment values produce a clear `configuration error: invalid
environment variable MCP_...` instead of a crash deep inside a tool.

## Paths

| OS | Config | Data |
| --- | --- | --- |
| Linux | `$XDG_CONFIG_HOME/mcp-anywhere` or `~/.config/mcp-anywhere` | `$XDG_DATA_HOME/mcp-anywhere` or `~/.local/share/mcp-anywhere` |
| macOS | `~/Library/Application Support/mcp-anywhere` | same |
| Windows | `%APPDATA%\mcp-anywhere` | `%LOCALAPPDATA%\mcp-anywhere` |

Files: `config.json`, `tokens.json`, `token` (legacy mirror), `state.json`,
`quota.json`, `ngrok.yml` (private `0600` config when an ngrok authtoken is
used), `logs/audit.log`, `logs/service.log`, `logs/tunnel.log`,
`approvals/pending/`, `approvals/decisions/`, `bin/` (tunnel binaries),
`venv/`.

## Examples

**Bearer-only, read-only, hidden health, tight rate limit**

```bash
mcp-anywhere config set auth.allow_path_token false
mcp-anywhere config set health_public true   # opt in only when required
mcp-anywhere access profile readonly
mcp-anywhere access rate 60
mcp-anywhere restart
```

**Allowlist command policy**

```bash
mcp-anywhere access policy allowlist
mcp-anywhere access allow-command "git status"
mcp-anywhere access allow-command "ls"
mcp-anywhere access allow-command "python -m pytest"
```

**Extra allowed host behind your own reverse proxy**

```bash
mcp-anywhere access host mcp.example.com
mcp-anywhere config set allowed_origins https://app.example.com
# several origins:
mcp-anywhere config set allowed_origins '["https://app.example.com","https://admin.example.com"]'
mcp-anywhere restart
```
