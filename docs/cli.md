# CLI reference

`mcp-anywhere <command> [options]` (or `python -m mcp_anywhere <command>`).
`mcp-anywhere --help` lists commands; `<command> --help` lists options.

## Lifecycle

| Command | What it does |
| --- | --- |
| `install` | one-call automatic install: config, token, service, tunnel, URL |
| `setup` | guided manual wizard with full explanations |
| `up [--foreground]` | run the server in the foreground (service managers call `up --foreground`) |
| `down` | stop the service and the process (verifies PID ownership first) |
| `restart` | restart the OS service |
| `stdio` | run a permanent local MCP server over stdin/stdout - no port/token/tunnel |
| `uninstall [--purge]` | remove the service; `--purge` also deletes config, tokens, logs and data (never your workspace files) |
| `status` | version, service, port, masked token, MCP URL and full access summary |
| `url` | print the MCP URL only (validates the stored tunnel URL) |
| `logs [-n N]` | tail `service.log`, `tunnel.log`, `audit.log` |
| `doctor [--json] [--strict]` | 30+ self-checks with hints; `--strict` also fails on warnings |
| `banner` | print the MCPANYWHERE banner |
| `version` | version, Python, platform |

### `install` options

```
--tunnel auto|none|quick|cloudflare|ngrok|tailscale   (default auto)
                       # auto picks a stable provider, else a permanent
                       # local-only service. `quick` is never auto-selected.
--port N                 --domain HOST       --name NAME
--profile readonly|balanced|power|paranoid
--approvals off|sensitive|all
--restrict PATHS         colon-separated allowed roots
--full-access            no file jail (needs --yes / --accept-risk)
--accept-risk / --yes    non-interactive risk acceptance
--no-service             do not register a boot/login service
--dry-run                write config, start nothing
--wait N                 seconds to wait for the URL (default 180)
--no-banner              suppress the single CLI wordmark
```

### `setup` options

```
--answers FILE           JSON answers (non-interactive wizard)
--non-interactive        use defaults without prompting
--dry-run                write config, start nothing
--wait N
--no-banner              suppress the single CLI wordmark
```

See [manual-setup.md](manual-setup.md) for answer keys.

## `access` - manual capability control

```
access show                                  full matrix + posture
access grant <tool|group>                    read | write | exec | meta
access revoke <tool|group>
access shell on|off
access readonly on|off
access approvals off|sensitive|all
access policy off|denylist|allowlist
access allow-command "git status"
access deny-command "docker run"
access profile readonly|balanced|power|paranoid
access root add|rm <path>
access deny-root add|rm <path>
access rate <per-minute>
access quota <per-hour>                       0 = unlimited
access host <hostname-pattern>               # add an allowed Host pattern
```

All changes are validated, audited, written atomically, and require
`mcp-anywhere restart` to affect a running server.

## `token` - credentials

```
token                       masked primary token
token --show                full primary token (handle with care)
token --rotate              revoke all previous tokens, print new token + URL
token --sync-scopes         align primary token scopes with the active policy
token --list                id, name, scopes, status, created
token --create NAME [--scope read|write|exec|<tool>|*] [--ttl SECONDS]
token --revoke ID
```

`--create` prints the token **once** and defaults to the `read` scope. Use it
as `Authorization: Bearer ...`. `--scope` may be repeated; exact tool names are
preferred. `--rotate` and `--sync-scopes` keep the primary token aligned with
the active tool policy. `--rotate` mirrors the new primary into the legacy
`token` file for external tooling.

## `approvals` - human-in-the-loop

```
approvals [--json] [--cleanup]
approve <id> | approve --all
deny <id>    | deny --all
```

Pending requests show the tool, client, remaining time and sanitised
arguments. See [access-control.md](access-control.md#5-human-approvals).

## `config` - validated configuration

```
config show                effective config as JSON (no secrets)
config path                all important paths
config set <dotted.key> <value>
config reset               defaults (token kept)
```

Examples:

```bash
mcp-anywhere config set auth.allow_path_token false
mcp-anywhere config set health_public true   # only if an unauthenticated probe is required
mcp-anywhere config set quota.max_calls_per_hour 500
mcp-anywhere config set allowed_roots "/srv/a:/tmp"
```

Booleans accept `1/0`, `true/false`, `yes/no`, `on/off`. Path lists
(`allowed_roots`, `denied_roots`) are pathsep-separated (`:` on POSIX, `;` on
Windows). Origins, host patterns and command strings may contain `:` and are
taken as one value; use a JSON array to set several at once:

```bash
mcp-anywhere config set allowed_origins '["https://app.example.com","https://admin.example.com"]'
mcp-anywhere config set allowed_hosts mcp.example.com:*
mcp-anywhere config set command_policy.allow '["git status","ls"]'
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | success |
| `1` | command failure, or `doctor` found failures (also `--strict` warnings) |
| `2` | configuration error (bad value or bad environment variable) |
| `130` | interrupted (`Ctrl-C`) |

## Common workflows

```bash
# Fresh, safest-possible install
mcp-anywhere install --tunnel none --profile readonly --no-service

# Inspect, then tighten a running server
mcp-anywhere access show
mcp-anywhere access shell off
mcp-anywhere access approvals sensitive
mcp-anywhere restart

# Rotate after a suspected leak
mcp-anywhere token --rotate      # update your connector, then:
mcp-anywhere restart
mcp-anywhere doctor --strict
```

## Notes

- All output that could contain a secret is masked by default. `token --show`
  and the URLs printed by `install` are the deliberate exceptions.
- `status`, `doctor` and `config show` never print a token.
- The URL printed by `install` **is** a credential. `Referrer-Policy:
  no-referrer` and `Cache-Control: no-store` protect it in browsers, but not
  in chat messages, screenshots or shell history.
