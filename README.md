# MCPANYWHERE

**Version 1.0.0 - first public release. ASCII-only output. No telemetry.**

```
+------------------------------------------------------------------------+
|                                                                        |
|  #   # ##### ####   ###  #   # #   # #   # #   # ##### ####  #####     |
|  ## ## #     #   # #   # ##  #  # #  #   # #   # #     #   # #         |
|  # # # #     ####  ##### # # #   #   # # # ##### ####  ####  ####      |
|  #   # #     #     #   # #  ##   #   ## ## #   # #     #  #  #         |
|  #   # ##### #     #   # #   #   #   #   # #   # ##### #   # #####     |
|                                                                        |
|  SECURE MCP FOR YOUR MACHINE  |  v1.0.0                                |
+------------------------------------------------------------------------+
```

**Turn any Linux, macOS or Windows machine into an MCP server that an AI agent
can drive - with explicit, revocable, audited access that you control.**

One call installs a private Python, the package, a supervised tunnel when one
is configured, a 256-bit token and a boot-persistent user service, then prints
the MCP URL. With no stable tunnel provider available it installs a permanent
local-only service instead of an ephemeral URL. Or take the guided manual path,
where every choice is explained before anything is written.

> **Read [docs/security.md](docs/security.md) before exposing anything.**
> This tool grants real access to a real machine. The URL is a password.
> A shell is not a sandbox.

---

## Quick start - one call, everything automatic

**Linux / macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh | bash
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1 | iex
```

The installer:

1. detects OS/CPU and installs `uv` + a private Python 3.12 into its own data dir;
2. installs `mcp-anywhere` into a private virtualenv;
3. picks the most permanent **stable** provider already usable (Tailscale ->
   ngrok -> named Cloudflare), or a permanent local-only service if none is
   configured; `quick` is never an automatic fallback;
4. generates a 256-bit token in a `0600` file inside a `0700` directory;
5. applies the **balanced** profile and confines file tools to
   `~/mcp-anywhere-workspace`;
6. registers a user-level service (systemd `--user` + linger / LaunchAgent /
   Scheduled Task) so it survives reboot without root;
7. verifies the base URL (public or loopback) and prints **one**
   **MCPANYWHERE** wordmark followed by a structured report: connection
   details, exact access granted, and the risks that remain.

Prefer to download and read the script first? That is the safer habit:

```bash
curl -fsSLO https://raw.githubusercontent.com/teaphile/mcpaw/main/install.sh
less install.sh && bash install.sh
```

Useful one-liner variants:

```bash
# local only, no tunnel, no inbound internet access
curl -fsSL .../install.sh | bash -s -- --tunnel none

# safest profile, no shell at all
curl -fsSL .../install.sh | bash -s -- --profile readonly

# human must approve every write / command
curl -fsSL .../install.sh | bash -s -- --approvals sensitive

# show the plan without starting anything
bash install.sh --dry-run
```

## Quick start - guided manual setup

```bash
bash install.sh --manual          # Windows: ...install.ps1 -Manual
# or, once installed:
mcp-anywhere setup
```

The wizard asks nine questions (network exposure, tunnel, capability profile,
allowed directories, shell, approvals, authentication method, command policy,
persistence). **Every option states what it installs, what access it grants,
what data leaves the machine and what risk remains.** It prints a full summary
and asks you to type `YES` before it writes a single file.

Scriptable for fleets:

```bash
mcp-anywhere setup --answers answers.json --dry-run
```

See [docs/manual-setup.md](docs/manual-setup.md) for the complete
choice-by-choice reference, and [docs/quickstart-hi.md](docs/quickstart-hi.md)
for a हिन्दी quick start.

---

## What you get

```
  PREFLIGHT / ACCESS REVIEW
      tunnel       tailscale (detected)
      profile      balanced - read/write + shell, no interactive approval
      token scopes read_file, list_dir, write_file, run_command, ...

  CONNECTION DETAILS
      base url     https://your-box.tail1234.ts.net
      mcp url      https://your-box.tail1234.ts.net/t/<256-bit-token>/mcp
      sse url      https://your-box.tail1234.ts.net/t/<256-bit-token>/sse

  ACCESS GRANTED TO THE AGENT
      file roots   /home/you/mcp-anywhere-workspace
      shell        ENABLED - bypasses the file jail
```

Paste the **MCP URL** into ChatGPT (Settings -> Connectors -> Add custom
connector, Authentication = **None** - the token is in the path). Local
clients can use the SSE URL, an `Authorization: Bearer` header, or a
permanent zero-network **stdio** registration:

```bash
mcp-anywhere stdio     # no port, no token, no tunnel
```

---

## Security model (summary)

| Control | Default |
| --- | --- |
| Authentication | 256-bit token, SHA-256 + constant-time verification; URL path and/or Bearer header |
| Wrong token | `404` (endpoint does not advertise itself) + audit entry + per-client lockout |
| Bind | `127.0.0.1` only; only the tunnel reaches it |
| DNS rebinding | Host allowlist with wildcard + live tunnel host updates, Origin checks, `Sec-Fetch-Site` rejection |
| Browser leaks | `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, CSP, `X-Frame-Options: DENY`, `nosniff` |
| Rate limiting | 240 req/min per client; proxy headers trusted **only** from a loopback peer when explicitly enabled |
| Body limit | 4 MiB, enforced on `Content-Length` and on streamed chunks |
| Path jail | symlink-resolved allowed roots + credential denylist + always-protected own config/state |
| Filesystem IO | `O_NOFOLLOW`, fd/path re-validation, atomic replace, hard-link protection |
| Shell | scrubbed environment, process-group kill on timeout, output caps, concurrency cap, denylist / **allowlist** modes |
| Human control | `approvals off|sensitive|all`, `access grant|revoke`, read-only mode, hourly tool-call quota |
| Tokens | multiple scoped/expiring tokens, exact tool-name scopes by default, rotation, revocation, `0600` atomic writes (plus a plaintext recovery copy for the primary URL) |
| Tool discovery | `tools/list` is filtered per token; disabled-by-policy tools are not registered at all |
| Audit | structured JSONL, secret redaction, log-injection safe, rotation, `0600` |
| Supply chain | allowlisted download hosts, size caps, optional SHA-256 pinning, no arbitrary archive extraction |

**Not protected:** a leaked URL, a compromised MCP client, prompt injection,
your tunnel provider (TLS terminates there), a local process running as the
same user, or a shell command that reads outside the file jail. To truly
confine the agent you must **disable the shell**. The denylist is a speed
bump, not a sandbox. OAuth 2.1 discovery is not implemented; this server
uses operator-managed static tokens. Full threat model:
[docs/security.md](docs/security.md) | [SECURITY.md](SECURITY.md).

---

## Capabilities

Thirteen tools, registered **only when policy allows** (disabled tools are not
even visible to the client):

| Tool | Group | Default | Notes |
| --- | --- | --- | --- |
| `read_file` | read | [YES] | offset/max_bytes, binary -> base64 |
| `list_dir` | read | [YES] | recursive, glob, entry caps |
| `stat_path` | read | [YES] | type/size/mode/timestamps |
| `hash_file` | read | [YES] | streamed SHA-256 |
| `search_files` | read | [YES] | name glob + literal content search, scan caps |
| `server_info` | meta | [YES] | current policy and limits, no secrets |
| `system_info` | meta | [YES] | redacted OS/arch/python, no hostname/user |
| `write_file` | write | [YES] | atomic replace / guarded append |
| `replace_in_file` | write | [YES] | exact replacement, bounded size |
| `delete_path` | write | [NO] opt-in | refuses roots and home |
| `copy_path` | write | [NO] opt-in | jail-checked source and destination |
| `move_path` | write | [NO] opt-in | jail-checked |
| `run_command` | exec | [YES] | legacy shell as your user; runs under the selected execution backend |
| `run_argv` | exec | [YES] | structured argv, no shell; `bwrap` sandbox when available, `unsafe-direct` requires explicit opt-in |

Every tool passes through one gate: token scope -> enabled/read-only/shell
policy -> hourly quota -> human approval -> implementation -> audit, with
sanitised errors. Disabled tools are not registered with MCP at all.

### Profiles

| Profile | What it means |
| --- | --- |
| `readonly` *(default)* | no shell, no writes, read/meta tools only; fresh installs start here |
| `balanced` | explicit opt-in: read/write + shell, destructive file tools off, unattended |
| `power` | explicit opt-in: every tool, no approval |
| `paranoid` | human approves every call, command allowlist, tight quota/rate limit, `/health` hidden |

```bash
mcp-anywhere access profile readonly
```

---

## Manual access control - change anything, any time

```bash
mcp-anywhere access show                    # full access matrix + posture
mcp-anywhere access grant delete_path       # enable one tool
mcp-anywhere access revoke write            # disable the whole write group
mcp-anywhere access shell off               # REAL confinement (removes run_command)
mcp-anywhere access readonly on
mcp-anywhere access root add ~/projects     # extend the file jail
mcp-anywhere access deny-root add ~/.ssh
mcp-anywhere access approvals sensitive     # human approval for risky calls
mcp-anywhere access policy allowlist        # only listed commands may run
mcp-anywhere access allow-command "git status"
mcp-anywhere access rate 60
mcp-anywhere restart
```

Approvals work even when the server is headless:

```bash
mcp-anywhere approvals            # pending calls with arguments
mcp-anywhere approve a_1a2b3c4d
mcp-anywhere deny a_1a2b3c4d
```

Token management:

```bash
mcp-anywhere token --show
mcp-anywhere token --rotate                       # instantly invalidates the old URL
mcp-anywhere token --create tablet --scope read --ttl 3600
mcp-anywhere token --list
mcp-anywhere token --revoke t_ab12cd
```

See [docs/access-control.md](docs/access-control.md) and
[docs/cli.md](docs/cli.md).

---

## Everyday commands

```bash
mcp-anywhere status       # service, port, URL, access summary
mcp-anywhere url          # just the MCP URL
mcp-anywhere doctor       # 30+ self-checks with hints (--json, --strict)
mcp-anywhere logs -n 80   # service, tunnel, structured audit log
mcp-anywhere config show  # full validated configuration
mcp-anywhere restart / down
mcp-anywhere uninstall --purge
```

`doctor` checks Python, dependencies, token length/permissions, config dir
permissions, loopback binding, port/process/service state, tunnel binaries,
URL validity and public reachability, host guard, body/rate limits, proxy
trust, audit, path jail, shell exposure, approvals, command policy and free
disk.

---

## Stable URLs

| Provider | Stable? | Needs |
| --- | --- | --- |
| `tailscale` | [YES] forever | free Tailscale account, logged in once, Funnel enabled |
| `ngrok` | [YES] | account + one reserved domain |
| `cloudflare` | [YES] | domain on Cloudflare + named tunnel |
| `quick` | [NO] per restart | nothing (opt-in testing only) |
| `none` | [YES] local service | nothing (no public URL) |

The auto installer picks the best **stable** provider available; if none is
configured it installs a permanent local-only service rather than handing you
an ephemeral hostname. A stable public URL requires infrastructure you own.
There is **no shared public endpoint and no authentication-free mode** anywhere
in this project. See [docs/tunnels.md](docs/tunnels.md).

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/installation.md](docs/installation.md) | auto installer, every flag, offline/idempotent installs |
| [docs/manual-setup.md](docs/manual-setup.md) | guided wizard, every choice explained |
| [docs/security.md](docs/security.md) | threat model, controls, residual risks, hardening |
| [docs/access-control.md](docs/access-control.md) | profiles, scopes, approvals, quotas, runtime changes |
| [docs/configuration.md](docs/configuration.md) | full config schema + all environment variables |
| [docs/cli.md](docs/cli.md) | complete command reference |
| [docs/architecture.md](docs/architecture.md) | module map, request flow, design decisions |
| [docs/tunnels.md](docs/tunnels.md) | provider setup and supervisor behaviour |
| [docs/clients.md](docs/clients.md) | ChatGPT, Claude, Cursor, stdio, Bearer |
| [docs/operations.md](docs/operations.md) | rotation, incident response, logs, updates |
| [docs/limitations.md](docs/limitations.md) | what this project cannot do - honestly |
| [docs/comparison.md](docs/comparison.md) | design review against related MCP systems and the 2025-11-25 specification |
| [docs/troubleshooting.md](docs/troubleshooting.md) | symptoms -> fixes |
| [docs/quickstart-hi.md](docs/quickstart-hi.md) | हिन्दी में शुरुआत |
| [SECURITY.md](SECURITY.md) | reporting a vulnerability |

---

## Project layout

```
install.sh / install.ps1         one-call bootstrap (auto) + --manual wizard
scripts/uninstall.*              complete removal
src/mcp_anywhere/
  _version.py                   single source of truth for the version
  presentation.py               the single ASCII wordmark + output sections
  capabilities.py               tool catalogue and exact scope model
  config.py                     validated schema, profiles, private atomic IO
  secrets.py                    token store, rotation, scopes, expiry
  security.py                   path jail, command policy, safe IO, redaction
  audit.py                      structured JSONL audit + rotation
  approvals.py                  human-in-the-loop approval queue
  policy.py                     capability/scopes/quota/approval enforcement
  middleware.py                 auth, host guard, rate limit, body limit, headers
  tools.py                      all 13 tools behind one policy/audit gate
  server.py                     FastMCP (Streamable HTTP / SSE / stdio)
  tunnel.py                     supervised tunnels + verified downloads
  service.py                    systemd / launchd / schtasks / cron
  doctor.py                     self-checks
  cli.py                        all commands + wizard
scripts/check_text.py           no-emoji / version / output-ownership policy
tests/                           unit, security and end-to-end tests
.github/workflows/               CI (3.10-3.13 x 3 OSes), CodeQL,
                                 dependency review, release artifacts
.github/ISSUE_TEMPLATE/          bug/feature forms + private security link
docs/                            installation, manual setup, threat model,
                                 access control, config, CLI, architecture,
                                 tunnels, clients, operations, limitations,
                                 troubleshooting, Hinglish quickstart
```

## How this compares

MCPANYWHERE is a **self-hosted machine bridge**, not a hosted MCP registry and
not a replacement for the official SDKs. [docs/comparison.md](docs/comparison.md)
reviews the official MCP specification, reference servers, the Python SDK and
a production remote-MCP OAuth template, and records which safeguards were
adopted (Origin validation, loopback bind, exact scopes, per-token discovery)
and which are explicit limitations (OAuth 2.1 discovery, OS sandboxing).

## Validation

The 1.0.0 branch passes 202 unit, security, middleware, service, CLI, tunnel,
repository-policy and live MCP protocol tests; Ruff, Bandit, `compileall`,
shell syntax, YAML/link checks, the ASCII text policy, wheel/sdist build, and
fresh-virtualenv installation smoke tests. See
[CONTRIBUTING.md](CONTRIBUTING.md) to run the same checks locally.

## Contributing / support

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
and [SUPPORT.md](SUPPORT.md). Security issues: [SECURITY.md](SECURITY.md).

## License

MIT - see [LICENSE](LICENSE). Use it only on machines you own or administer,
with a token you control.
