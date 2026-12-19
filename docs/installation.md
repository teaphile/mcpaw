# Installation

Two supported paths. Both end with a working MCP URL (or a local stdio
registration) and both are idempotent - re-run to update.

| Path | Command | When |
| --- | --- | --- |
| **Automatic (default)** | `curl -fsSL .../install.sh \| bash` | one call, sane secure defaults, everything installed |
| **Guided manual** | `bash install.sh --manual` | you want to choose and understand every permission |

By default both paths install a **permanent, reboot-persistent user service**;
the manual wizard can opt out (`persist = no`). A stable *public* URL
additionally needs a tunnel provider you own; with none configured the auto
installer chooses a permanent local-only service instead of an ephemeral URL
(see [Provider auto-detection](#provider-auto-detection)).

## 1. Automatic install

### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh | bash
```

### Windows

```powershell
irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1 | iex
```

To pass parameters to a downloaded PowerShell script, wrap it in a
scriptblock - parameters cannot be appended directly to `iex`:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1))) -Manual
```

### Safer: download, read, then run

Piping a remote script straight into a shell is convenient but trusts the
network and the repository at that moment. The safer habit:

```bash
curl -fsSLO https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh
less install.sh
bash install.sh --check
```

```powershell
irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1 -OutFile install.ps1
notepad .\install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Check
```

Pin a release and verify the tarball if you manage a fleet:

```bash
MCP_ANYWHERE_VERSION=v1.0.0 \
MCP_ANYWHERE_SHA256=<sha256-of-source-tarball> \
  bash install.sh --yes
```

### What it installs

| Component | Location | Why |
| --- | --- | --- |
| `uv` | `<data>/bin/uv` (or system `uv` if present) | private, reproducible Python |
| Python 3.12 + venv | `<data>/venv` | isolated from OS packages; `apt autoremove` / `brew cleanup` cannot touch it |
| `mcp-anywhere` | `<data>/venv` | the server |
| Tunnel binary (if needed) | `<data>/bin` | allowlisted HTTPS download with size caps, optional SHA-256 pinning, private staging; only when no system binary exists |
| Private ngrok config (if used) | `<data>/ngrok.yml` | `0600`; lets a headless service use `NGROK_AUTHTOKEN` without putting it in argv |
| Config + tokens | `<config>/config.json`, `tokens.json` | `0600`, inside `0700` |
| Logs / state / approvals | `<data>/` | `0600`/`0700` |
| User service | systemd `--user`, LaunchAgent or Scheduled Task | survives reboot, no root |
| Workspace | `~/mcp-anywhere-workspace` | default file jail for the file tools |

Default paths:

| OS | Data | Config |
| --- | --- | --- |
| Linux | `~/.local/share/mcp-anywhere` (or `$XDG_DATA_HOME`) | `~/.config/mcp-anywhere` (or `$XDG_CONFIG_HOME`) |
| macOS | `~/Library/Application Support/mcp-anywhere` | same |
| Windows | `%LOCALAPPDATA%\mcp-anywhere` | `%APPDATA%\mcp-anywhere` |

Override with `MCP_ANYWHERE_HOME` and `MCP_ANYWHERE_CONFIG_DIR`.

### Output contract

Earlier development builds printed the wordmark from both the bootstrap
script and the Python CLI. That is fixed: the shell / PowerShell bootstrap
prints only `[BOOTSTRAP]` progress lines, and the Python CLI prints exactly
one framed `MCPANYWHERE` wordmark followed by labelled sections. The same
hierarchy is used by automatic install, guided setup, status, doctor and token
commands. `--no-banner` suppresses the single CLI wordmark; it does not create
a second output style. All output is ASCII and honours `NO_COLOR`.

### Provider auto-detection

`--tunnel auto` (default) picks the most permanent provider already usable:

1. `tailscale` - binary present and `tailscale status --json` succeeds ->
   `https://<machine>.<tailnet>.ts.net`
2. `ngrok` - `NGROK_AUTHTOKEN`, `<data>/ngrok.yml`, or an existing ngrok config
   file found
3. `cloudflare` - `~/.cloudflared/*.json` named-tunnel credentials, or
   `MCP_DOMAIN` set
4. `none` - nothing found: a **permanent local-only service**, no public URL

`quick` is deliberately **not** an auto fallback: its hostname changes on every
restart, which would break a permanent connector. Use `--tunnel quick` only for
a temporary demo. No account is created and no credential is requested
automatically: a stable public URL inherently requires infrastructure you own.

### All installer options

```
MODE
  --auto                 one-call automatic install (default)
  --manual               guided wizard (see docs/manual-setup.md)
  --answers FILE         JSON answers for --manual
  --uninstall            remove service + data
  --check                run `mcp-anywhere doctor` afterwards

SETUP (auto)
  --tunnel NAME          auto | none | quick | cloudflare | ngrok | tailscale
                         (auto uses a stable provider or none; never quick)
  --port N               local port (default 8000)
  --profile NAME         readonly | balanced | power | paranoid
  --approvals MODE       off | sensitive | all
  --domain HOST          reserved hostname
  --name NAME            named Cloudflare tunnel
  --restrict PATHS       colon-separated allowed roots
  --full-access          no file jail (requires --yes or --accept-risk)
  --no-service           do not register a boot/login service
  --dry-run              write config, show the plan, start nothing
  --yes                  non-interactive, accept prompts

GENERAL
  --repo OWNER/REPO      default teaphile/mcpaw
  --branch NAME          default main
  --version TAG          install a tag instead of a branch
  --no-banner            suppress the single CLI wordmark
  -h, --help
```

Windows equivalents: `-Manual` (shortcut for `-Mode manual`), `-Mode`,
`-Tunnel`, `-Port`, `-ProfileName`, `-Approvals`, `-Domain`, `-Name`,
`-Restrict`, `-FullAccess`, `-NoService`, `-DryRun`, `-Yes`, `-NoBanner`,
`-Repo`, `-Branch`, `-Version`, `-Uninstall`, `-Check`, `-Answers`, `-Help`.

### Examples

```bash
# Local only - no tunnel, no inbound internet access
curl -fsSL .../install.sh | bash -s -- --tunnel none

# Read-only inspection server on a fixed port
bash install.sh --profile readonly --port 8123 --yes

# Every write and command needs a human click
bash install.sh --approvals sensitive

# Confine file tools to two directories
bash install.sh --restrict "$HOME/projects:/tmp"

# Plan only (writes config, starts nothing)
bash install.sh --dry-run
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Tunnel ngrok -Domain my.ngrok-free.app
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ProfileName paranoid -NoService
```

### Environment variables

`MCP_ANYWHERE_HOME`, `MCP_ANYWHERE_CONFIG_DIR`, `MCP_ANYWHERE_REPO`,
`MCP_ANYWHERE_BRANCH`, `MCP_ANYWHERE_VERSION`, `MCP_ANYWHERE_SHA256`,
`MCP_UV_SHA256`, `MCP_CLOUDFLARED_SHA256`, `MCP_NGROK_SHA256`,
`MCP_TUNNEL`, `MCP_PORT`, `MCP_DOMAIN`, `MCP_TUNNEL_NAME`,
`MCP_ALLOWED_ROOTS`, `NGROK_AUTHTOKEN`, `NO_COLOR`.

See [configuration.md](configuration.md) for the server-side variables.

## 2. Install without the bootstrap script

If you already have Python 3.10+:

```bash
python -m venv ~/.venvs/mcpaw
~/.venvs/mcpaw/bin/pip install "mcp-anywhere @ git+https://github.com/teaphile/mcpaw"
~/.venvs/mcpaw/bin/mcp-anywhere install --tunnel none --no-service
```

From a checkout:

```bash
pip install -e .
mcp-anywhere setup                     # guided
mcp-anywhere install --tunnel none     # automatic
```

## 3. Verify

```bash
mcp-anywhere status
mcp-anywhere doctor
mcp-anywhere logs -n 50
curl -i "$(mcp-anywhere url | sed 's#/t/.*##')/health"
```

Expected health response: `{"status":"ok"}`. A `404` from the MCP URL means
the token in the URL is wrong or was rotated.

## 4. Offline / air-gapped install

1. On a connected machine: download the source tarball and the `uv` archive,
   and build a wheel (`python -m build`).
2. Transfer the wheel and its dependencies (or a pre-populated wheelhouse) to
   the target.
3. `pip install --no-index --find-links ./wheelhouse mcp_anywhere-1.0.0-py3-none-any.whl`
4. `mcp-anywhere install --tunnel none` and configure a tunnel separately, or
   use `mcp-anywhere stdio` for local clients.

`--tunnel none` never downloads a binary. Other providers download lazily on
first start; pre-place `cloudflared` / `ngrok` on `PATH` or in `<data>/bin`.

## 5. Reboot, updates, removal

- **Reboot:** systemd user unit with `loginctl enable-linger` (Linux),
  LaunchAgent `KeepAlive` (macOS), logon Scheduled Task (Windows). The tunnel
  supervisor restarts the child with exponential backoff.
- **Update:** re-run the installer. Config and tokens are preserved.
- **Remove:** `mcp-anywhere uninstall --purge`, or
  `bash scripts/uninstall.sh` / `scripts/uninstall.ps1`. This removes the
  service, venv, logs, config and tokens - **not** your workspace files.

## 6. Troubleshooting installation

| Symptom | Fix |
| --- | --- |
| `curl: command not found` / `tar` missing | install them, or install from a checkout with pip |
| `could not create a virtualenv` | needs Python 3.10+; `uv` will try to download 3.12 |
| port already in use | `mcp-anywhere down`, or `--port <n>` |
| no URL after 180 s | `mcp-anywhere logs`, `doctor`, check firewall / tunnel credentials |
| service not running after reboot | `systemctl --user status mcp-anywhere`, `loginctl show-user $USER -p Linger` |
| Windows task does not start | Task Scheduler -> `mcp-anywhere` -> Run; check `service.log` |
| URL changed after reboot | you are on `quick`; use `tailscale`/`ngrok`/`cloudflare` |

See [troubleshooting.md](troubleshooting.md).
