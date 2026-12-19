# Manual / guided setup - every choice explained

Run:

```bash
bash install.sh --manual
# or, once installed:
mcp-anywhere setup
```

Windows: `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Manual`
(or `-Mode manual`), then `mcp-anywhere setup`. For a downloaded script, use
`& ([scriptblock]::Create((irm .../install.ps1))) -Manual`.

The wizard prints, for **every option**, what it installs, what access it
grants, what data leaves the machine and what risk remains. In interactive
mode it writes nothing until you type `YES` at the end; `Ctrl-C` at any point
changes nothing. In scripted mode (`--answers` / `--non-interactive`) the final
confirmation is skipped by design - review the answers file first.

For automation, provide answers as JSON:

```bash
mcp-anywhere setup --answers answers.json --dry-run
```

`--dry-run` still writes the configuration (so you can inspect it) but starts
no service and opens no port.

---

## Question 1 - Where should the server be reachable?

| Choice | Installed | Access granted | Data leaving the machine | Risk that remains |
| --- | --- | --- | --- | --- |
| **This machine only (127.0.0.1)** - recommended to start | no tunnel, no inbound internet | local MCP clients on this machine only | none | a local process as your user |
| **Public HTTPS URL** | a tunnel (Tailscale/ngrok/Cloudflare/quick) | anyone who has the URL | tool arguments, file contents and command output to the MCP client; TLS terminates at your tunnel provider | leaked URL, malicious client, prompt injection, provider |

There is **no telemetry** and **no shared public endpoint** in this project.
For local-only use, prefer `mcp-anywhere stdio` (permanent, zero network).

## Question 2 - Which tunnel provider?

*Skipped automatically when you chose local-only.*

| Choice | Permanence | What you must have | What it sends |
| --- | --- | --- | --- |
| **Tailscale Funnel** (recommended) | permanent `https://<machine>.<tailnet>.ts.net` | free Tailscale account, logged in once, Funnel enabled | traffic through Tailscale's edge |
| **Cloudflare named tunnel** | permanent, your domain | `cloudflared tunnel login/create/route dns`, domain on Cloudflare | traffic through Cloudflare |
| **ngrok** | permanent with a reserved domain | `NGROK_AUTHTOKEN` + reserved domain in `MCP_DOMAIN` | traffic through ngrok; free tier shows an interstitial for browsers |
| **Quick tunnel** | **ephemeral**, new hostname on every restart | nothing | traffic through Cloudflare; **your connector breaks after reboot**. Never chosen by auto-detect |

A permanent URL cannot be created without infrastructure you own - the wizard
never invents a shared hostname, and the automatic installer falls back to a
permanent local-only service rather than an ephemeral URL. See
[tunnels.md](tunnels.md).

## Question 3 - Capability profile

| Choice | Tools the agent can see | What it can do to the machine |
| --- | --- | --- |
| **Read-only (safest)** | `read_file`, `list_dir`, `stat_path`, `hash_file`, `search_files`, `server_info` | inspect files inside allowed roots; cannot modify anything |
| **Balanced (recommended)** | the above + `write_file`, `replace_in_file`, `run_command`, `system_info` | create/overwrite files, run any shell command as your user |
| **Power user** | all 13 tools including `delete_path`, `copy_path`, `move_path` | delete/move anything the jail allows; maximum trust |
| **Paranoid** | all except `delete_path` | same as balanced but **every call waits for a human click**, commands restricted to an allowlist, 60 req/min and 500 calls/hour, `/health` hidden |

You can switch at any time: `mcp-anywhere access profile <name>`.

## Question 4 - Which directories may the FILE tools touch?

| Choice | Meaning | Notes |
| --- | --- | --- |
| **Dedicated workspace (recommended)** | `~/mcp-anywhere-workspace` | created for you; file tools are jailed here |
| **Whole home directory** | `~` | convenient, but personal files and project secrets become readable |
| **Custom paths** | colon-separated list | symlinks are resolved before the check |
| **Unrestricted** | any path | dangerous: file tools can read `/etc`, keys, other users' readable data |

Additionally the wizard asks whether to block `~/.ssh`, `~/.aws`, `~/.gnupg`,
`~/.kube`, `~/.docker` (default **yes**). MCPANYWHERE's own config, token,
state and approval files are **always** protected regardless of this choice.

> **Critical:** this jail applies to the file tools and to the command's
> starting directory only. It does **not** restrict what a shell command can
> read. Question 5 is the real confinement switch.

## Question 5 - Allow shell commands?

| Choice | Effect |
| --- | --- |
| **No (real confinement)** | `run_command` is removed from the tool list entirely. This is the only way to genuinely limit the agent to the directories above (short of an OS sandbox/VM). |
| **Yes** | The agent runs a shell **as your user**: it can install packages, use git/docker, reach the network, and read any file the user can read. The path jail does not apply. The denylist and audit log are speed bumps, not a sandbox. |

## Question 6 - Require a human click before risky actions?

| Choice | Behaviour | Consequence |
| --- | --- | --- |
| **No (off)** | unattended; remote connectors work | an agent (or anyone with the URL) acts immediately |
| **Sensitive** | `write_file`, `replace_in_file`, destructive tools and `run_command` block until approved | `mcp-anywhere approve <id>` must be run on this machine; calls time out if nobody is present |
| **All** | every tool call blocks | maximum control, unusable for unattended automation |

Approval files live under `<data>/approvals/` and are protected from the file
tools, so the agent cannot approve itself. See
[access-control.md](access-control.md#5-human-approvals).

## Question 7 - How should clients authenticate?

| Choice | Effect | Trade-off |
| --- | --- | --- |
| **URL token AND Bearer (recommended)** | ChatGPT uses the path token, local clients can use `Authorization: Bearer` | URL appears in browser history, screenshots, proxy logs and (without our headers) referrers |
| **Bearer header only** | no secret in the URL | ChatGPT custom connectors cannot send a static header, so they will not work |
| **URL path token only** | simplest | same leak risk, no header alternative |

All modes use 256-bit tokens, SHA-256 + constant-time verification, `404` on
failure and a per-client lockout. The primary token receives **exact tool-name
scopes** matching the capabilities chosen above, so `tools/list` shows only
those tools. Scoped/expiring tokens for other clients can be created later with
`mcp-anywhere token --create` (default scope: `read`).

## Question 8 - Command policy

| Choice | Effect |
| --- | --- |
| **Denylist (default)** | blocks ~25 known catastrophic patterns (`rm -rf /`, `mkfs`, `dd` to disks, `curl \| sh`, fork bombs, `shutdown`, `format c:`, ...). **Best effort - trivially bypassed by a determined agent.** |
| **Allowlist** | only explicitly listed command prefixes may run - the only real command restriction. Add with `access allow-command`. |
| **Off** | no filtering; only for a disposable, isolated machine. |

Independently of this choice, every command runs with a scrubbed environment,
a timeout that kills the whole process group, output caps, a concurrency cap
and an audit entry.

## Question 9 - Start automatically after reboot/login?

| Choice | What is registered |
| --- | --- |
| **Yes** | Linux: `systemd --user` unit + `loginctl enable-linger`; macOS: LaunchAgent with `KeepAlive`; Windows: logon Scheduled Task. No root required. |
| **No** | nothing registered; start with `mcp-anywhere up` each time. |

Generated service files are escaped, carry a managed-by marker, and are removed
only by this project's uninstaller.

## Specifics

The wizard then asks for: local port (default 8000), reserved domain, named
Cloudflare tunnel, custom roots (if chosen), and whether to block credential
directories.

## The summary screen

Before applying, the wizard prints:

```
  Installed        Python package + venv, user service
  Network          local / public via <provider>
  Data leaving     tool arguments, file contents, command output -> your MCP
                   client only. No telemetry.
  Agent access     <exact list of enabled tools>
  File jail        <roots> or UNRESTRICTED
  Shell            ON - bypasses the jail / OFF
  Approvals        off | sensitive | all
  Persistence      OS user service / manual
  Token            256-bit, 0600 in <config dir>
  NOT protected    a leaked URL, a malicious/compromised MCP client,
                   prompt injection, your tunnel provider, or a shell
                   command that reads outside the file jail
```

Type `YES` to apply. Anything else aborts with no changes.

## Example answers file

```json
{
  "exposure": "local",
  "provider": "none",
  "profile": "readonly",
  "roots": "workspace",
  "shell": "no",
  "approvals": "sensitive",
  "auth": "both",
  "policy": "allowlist",
  "persist": "no",
  "port": 8123,
  "protect_credentials": "yes"
}
```

Valid values: `exposure` = `local|internet`; `provider` =
`tailscale|cloudflare|ngrok|quick|none`; `profile` =
`readonly|balanced|power|paranoid`; `roots` =
`workspace|home|custom|full`; `shell`/`protect_credentials` = `yes|no`;
`approvals` = `off|sensitive|all`; `auth` = `both|bearer|path`; `policy` =
`denylist|allowlist|off`; `persist` = `yes|no`. Optional: `domain`, `name`,
`roots_paths`.

## After setup

```bash
mcp-anywhere access show     # verify exactly what you granted
mcp-anywhere doctor          # 30+ checks
mcp-anywhere status          # URL + access summary
mcp-anywhere logs -n 50
```
