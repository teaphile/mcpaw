# Access control: give the agent exactly what you choose

Every capability is explicit, revocable at runtime, and recorded. Nothing is
granted by a tool simply existing in the source code: a tool is registered with
the MCP server **only if the policy enables it**, and re-checked at call time.

## 1. The four layers

```
 1. Token scope       exact tool names (default), or read | write | exec | * | <tool-name>
 2. Server policy     profile, tools.allow / tools.deny, read_only, allow_shell
 3. Call policy       command_policy, quotas, approvals
 4. Data policy       allowed_roots, denied_roots, size/time/output caps
```

A call must pass all four. The check order is implemented in
`policy.Policy.authorize()`:

```
spec exists -> token scope -> tool enabled -> read-only -> shell allowed
-> quota -> human approval
```

## 2. Profiles

Applied once at install/setup time (later manual edits are never overwritten):

| Profile | read_only | shell | tools | approvals | command policy | rate/quota |
| --- | --- | --- | --- | --- | --- | --- |
| `readonly` | yes | off | 6 read/meta tools only | off | denylist | 240/min, unlimited |
| `balanced` *(default)* | no | on | all except delete/copy/move | off | denylist | 240/min, unlimited |
| `power` | no | on | all 13 | off | denylist | 240/min, unlimited |
| `paranoid` | no | on | all except delete | **all** | allowlist | 60/min, 500/hour |

```bash
mcp-anywhere access profile readonly
mcp-anywhere access show
```

Profiles are defined in `config.PROFILES` and applied when selected (at
install/setup or with `access profile`). Changing a setting afterwards marks
the profile `custom`; selecting a profile again re-applies it explicitly.

## 3. Tool groups and scopes

| Group | Tools | Required scope |
| --- | --- | --- |
| `read` | `read_file`, `list_dir`, `stat_path`, `hash_file`, `search_files` | `read` |
| `write` | `write_file`, `replace_in_file`, `delete_path`, `copy_path`, `move_path` | `write` |
| `exec` | `run_command`, `run_argv` | `exec` |
| `meta` | `server_info`, `system_info` | `read` |

Scopes are attached to tokens:

```bash
mcp-anywhere token --create phone --scope read --ttl 3600
# prints the token ONCE; use it as: Authorization: Bearer <token>
mcp-anywhere token --list
mcp-anywhere token --revoke t_ab12cd
```

`*` grants everything and is accepted only for explicit overrides; the old
`admin` alias is no longer issued. New primary tokens receive **exact tool
names** derived from the active policy, secondary tokens default to `read`,
and `mcp-anywhere token --sync-scopes` realigns the primary after manual
changes. Scopes are enforced **on every call** by `Policy.authorize()` and
recorded in the audit log with the token id as `actor`.

> `tools/list` is filtered per token: a client sees only the server-enabled
> tools its token may call. Disabled-by-policy tools are not registered at all
> and are invisible to every client. stdio has no token and sees all
> server-enabled tools.

## 4. Runtime commands

```bash
mcp-anywhere access show                          # matrix + posture + limits

mcp-anywhere access grant delete_path             # enable one tool
mcp-anywhere access revoke write                  # disable a whole group
mcp-anywhere access shell off                    # removes run_command entirely
mcp-anywhere access readonly on
mcp-anywhere access approvals sensitive           # off | sensitive | all
mcp-anywhere access policy allowlist              # off | denylist | allowlist
mcp-anywhere access allow-command "git status"
mcp-anywhere access deny-command "docker run"
mcp-anywhere access profile paranoid
mcp-anywhere access root add ~/projects           # extend the file jail
mcp-anywhere access root rm ~/projects
mcp-anywhere access deny-root add ~/.ssh
mcp-anywhere access rate 60                       # requests/minute
mcp-anywhere access quota 500                     # tool calls/hour, 0 = off
mcp-anywhere access host mcp.example.com          # extra allowed Host header
mcp-anywhere restart                              # apply to a running service
```

`grant` with a group name expands to every tool in that group. If a
`tools.allow` whitelist is active (e.g. after `readonly`), `grant` adds to it;
otherwise it removes from `tools.deny`.

Everything is also editable through the validated schema:

```bash
mcp-anywhere config set auth.allow_path_token false   # Bearer-only, no URL token
mcp-anywhere config set health_public true   # opt in only if a monitor needs it
mcp-anywhere config set audit.max_bytes 52428800
mcp-anywhere config show
mcp-anywhere config reset
```

## 5. Human approvals

`approvals.mode = sensitive` or `all` makes risky calls wait for a local human,
even when the server runs as a headless service:

```
agent calls write_file
   -> pending/<id>.json written (0600)
   -> tool call blocks (default 120 s, configurable)
   -> operator:  mcp-anywhere approvals
                mcp-anywhere approve a_1a2b3c4d
   -> decisions/<id>.json written -> call proceeds or is refused
```

```bash
mcp-anywhere approvals --json
mcp-anywhere approve a_1a2b3c4d
mcp-anywhere deny a_1a2b3c4d
mcp-anywhere approve --all
mcp-anywhere approvals --cleanup
```

Notes:

- Remote connectors will time out if nobody approves. Use `off` for
  unattended automation.
- Pending requests expire; on shutdown all pending requests are denied so no
  thread stays blocked.
- The approvals directory is inside `data_dir()` and is protected from the
  file tools - an agent cannot approve itself.
- Approvals are a control against **remote** callers, not against a local
  process running as your user (which can write the decision file directly).

## 6. Filesystem jail - what it does and does not do

`allowed_roots` applies to `read_file`, `write_file`, `replace_in_file`,
`list_dir`, `stat_path`, `hash_file`, `search_files`, `delete_path`,
`copy_path`, `move_path` and to the default working directory of
`run_command`.

It does **not** apply to what a shell command can read:

```bash
mcp-anywhere access root add ~/sandbox
# agent: run_command("cat ~/.ssh/id_rsa")   <- STILL POSSIBLE while shell is on
mcp-anywhere access shell off               <- this actually confines it
```

Additional protections that always apply:

- `denied_roots` defaults to `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`,
  `~/.docker`.
- MCPANYWHERE's own config, tokens, state, quota and approvals files can never
  be read or written through the file tools.
- Symlinks are resolved before the jail check; recursive walks re-check each
  entry.

## 7. Command policy details

| Mode | Behaviour |
| --- | --- |
| `denylist` | Blocks ~25 catastrophic patterns plus your `deny` literals. Best effort only. |
| `allowlist` | Only commands whose first token (or first two tokens) match an entry in `allow` may run. Real restriction. |
| `off` | No filtering. Only for disposable, isolated machines. |

`allow` entries are prefixes: `"git status"` allows `git status --short`, and
`"ls"` allows `ls -la`. Each shell segment separated by `;`, `&` or `|` is
checked, so `ls && curl evil` is refused in allowlist mode.

Regardless of mode, commands get: a scrubbed environment, a timeout that kills
the whole process group, output caps, a concurrency cap and a full audit entry.

## 8. Audit

`logs/audit.log` is JSON Lines. Example (redacted, formatted here):

```json
{
  "ts": "2026-12-15T09:31:02.412+00:00",
  "event": "tool_call",
  "tool": "run_command",
  "args": {"command": "git status", "cwd": "/home/me/project"},
  "status": "ok",
  "duration_ms": 41,
  "request_id": "9f3a1c2d...",
  "actor": "t_ab12cd",
  "client": "127.0.0.1"
}
```

Other events: `auth` (ok/failed), `security` (rate_limit, invalid_host,
invalid_origin, body_limit, approvals, tokens), `config` (install, set,
reset, access). Review with:

```bash
mcp-anywhere logs -n 100
jq 'select(.status=="error")' ~/.local/share/mcp-anywhere/logs/audit.log
```

## 9. Recommended combinations

| Situation | Settings |
| --- | --- |
| Public ChatGPT connector on your main laptop | `readonly`, Bearer-only if supported, hidden `/health` (default), short-lived scoped token, approvals `sensitive` |
| Coding agent in a dedicated VM | `balanced`, `root add ~/project`, denylist, audit on |
| CI / disposable container | `power`, allowlist for a handful of build commands, quota 500/h |
| Shared family machine | `readonly` + no shell, or do not install |
