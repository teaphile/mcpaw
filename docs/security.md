# Security & threat model

> **One sentence:** anyone who has your MCP URL can exercise every capability
> the current policy grants, on that machine, as your user account. The URL is
> a password. A shell is not a sandbox.

This document is deliberately blunt. A tool that exposes a machine to an AI
agent must not advertise a stronger guarantee than it can actually enforce.

## 1. What MCPANYWHERE is

A single Python process bound to `127.0.0.1`, fronted by a tunnel you own,
speaking MCP over Streamable HTTP / SSE / stdio. It exposes a configurable set
of file and command tools. It is **not** a container, VM, syscall sandbox or
privilege boundary.

## 2. Assets

| Asset | Where |
| --- | --- |
| Files readable/writable by your OS user | everywhere |
| Your credentials (`~/.ssh`, `~/.aws`, browser data, `.env` files) | everywhere |
| The MCP token | `tokens.json` (`0600`) and the URL you pasted into a client |
| Command execution as your user | `run_command`, if `allow_shell` is on |
| Audit trail | `logs/audit.log` (JSONL, `0600`, rotated) |

## 3. Threat model

| Adversary | Can they act on the machine? | Mitigation |
| --- | --- | --- |
| Internet scanner looking for open MCP servers | **No** - every route except a minimal `/health` needs a 256-bit token; failures return `404` | token, `404` obscurity, per-client lockout |
| Someone who saw the URL in a screenshot, chat, browser history, CI log, proxy log or referrer | **Yes** - this is the main real-world risk | `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, scoped tokens, rotation, audit |
| A malicious/compromised MCP client or AI provider | **Yes, within policy** | disable shell, allowlist commands, approvals, quotas, read-only profile |
| Prompt injection in a file/webpage the agent reads | **Yes, indirectly** | `INSTRUCTIONS` tell the model content is data; approvals, denylist/allowlist, audit. This is defence in depth, not a guarantee |
| Malicious website visited in your browser (DNS rebinding / CSRF) | **No** - Host allowlist (loopback + your tunnel host), Origin validation, `Sec-Fetch-Site: cross-site` rejection, no wildcard CORS | `HostGuardMiddleware` |
| Local process running as your user | **Yes** | not a boundary this project claims to provide. Use a dedicated OS user |
| Local process running as a *different* user | **No** for reading the token (`0700` dir / `0600` files); the loopback port itself is reachable but needs the token | file permissions, token |
| Your tunnel provider | **Yes** - TLS terminates there; it sees URLs and payloads | choose a provider you trust; Tailscale/own Cloudflare; rotate after provider incidents |
| A network attacker between you and the tunnel | **No** (HTTPS) | never set `MCP_HOST=0.0.0.0` and connect over plain HTTP |
| Supply-chain attacker serving a fake `cloudflared`/`ngrok` | **Mitigated** | HTTPS + host allowlist, size caps, optional SHA-256 pinning, no archive path traversal / symlink extraction |
| Attacker who can edit your config file | **Yes** (they already have your user) | config is `0600`; `validate_config` rejects injections; service files carry a managed marker |

## 4. Controls, in the order a request passes them

```
client -> tunnel -> uvicorn
  1. RequestContextMiddleware     request id, timing, generic 500 (no tracebacks)
  2. SecurityHeadersMiddleware    no-referrer / no-store / CSP / DENY / nosniff
  3. HostGuardMiddleware          Host allowlist + Origin + Sec-Fetch-Site -> 421/403
  4. BodyLimitMiddleware          Content-Length AND streamed bytes -> 413
  5. RateLimitMiddleware          240/min per client + auth-failure lockout -> 429
  6. AuthMiddleware               path token or Bearer -> 404; scopes + actor
  7. Starlette routes             /health, /mcp, /sse
  8. Policy.authorize             tool enabled? scope? quota? human approval?
  9. Toolbox                      jail, safe IO, command policy, caps
 10. AuditLogger                  JSONL, redacted, rotated
```

Rate limiting sits **outside** authentication. In the unpublished prototype
it was inside, so unauthenticated probes consumed no budget at all.

### 4.1 Authentication

- 256-bit `secrets.token_urlsafe(32)` per install.
- Verification compares **SHA-256 digests** with `hmac.compare_digest`, for
  both the URL-path token and `Authorization: Bearer`. No plaintext
  comparison, no early exit on a match.
- `tokens.json` stores each token's digest **and a plaintext recovery copy**
  (so the CLI can print the primary URL). The file is `0600` inside a `0700`
  directory; a local process running as the same user can still read it.
- Several tokens can be valid at once. Tokens may have group scopes (`read`,
  `write`, `exec`), exact tool names, an explicit `*`, or an expiry, and can
  be revoked individually. New primary tokens use exact tool-name scopes;
  secondary tokens default to `read`. The primary token is used to build the
  URL. Scopes are checked on every tool call and `tools/list` is filtered per
  token. `doctor` warns on wildcards and stale primary scopes.
- Wrong/missing token -> `404 Not Found`, plus an `auth` audit event.
- `auth.max_failed_per_min` (default 30) triggers a 60-second `429` lockout
  for that client.
- Token registry is written atomically with `0600` inside a `0700` directory -
  there is no window where it is world-readable.
- **Trade-off:** the token is in the URL because ChatGPT custom connectors
  cannot send a static header. URLs leak more easily than headers. Use
  `--auth bearer` in the wizard / `auth.allow_path_token=false` if your client
  supports headers, and use scoped short-lived tokens for secondary clients.

### 4.2 Network exposure

- Default bind `127.0.0.1`. `doctor` warns on any other host.
- Host allowlist: loopback, configured `allowed_hosts`, and provider patterns
  (`*.trycloudflare.com`, `*.ngrok-free.app`, `*.ts.net`, your domain). The
  tunnel supervisor adds the discovered hostname live, so an explicitly
  requested `quick` tunnel works without a wildcard `*`. Auto-detect never
  falls back to an ephemeral provider; with no stable provider it installs a
  permanent local-only service.
- `allowed_hosts` entries are validated (exact host, `host:*`, `*.domain`, or
  a bracketed IPv6 literal). `allowed_origins` entries must be bare
  `http(s)://host[:port]` values with no path, query or credentials.
- `Origin` must be same-origin or explicitly allowed; `Sec-Fetch-Site:
  cross-site` is rejected. No CORS wildcard.
- The MCP SDK's `TransportSecuritySettings` is intentionally disabled because
  it only supports exact hosts and `:*` ports and therefore produces false
  `421`s behind tunnels. Our middleware is stricter, not weaker.
- `/health` requires a token by default (`health_public=false`) and returns
  only `{"status":"ok"}`. `health_detail` and `health_public=true` are
  available; leaving it hidden removes the last unauthenticated route.

### 4.3 Rate / size limits

- Token bucket per client, 240/min default, periodic pruning, bounded keys.
- `X-Forwarded-For` / `cf-connecting-ip` / `x-real-ip` are **ignored** unless
  `rate_limit_trust_proxy_headers=true` **and** the TCP peer is loopback.
  Otherwise a client could rotate the header on every request and get a fresh
  bucket. `rate_limit_trusted_hops` selects which XFF element to use.
- Body limit 4 MiB, checked on `Content-Length` and on streamed chunks.
- Concurrency: `max_concurrent_commands` (default 2).

### 4.4 Filesystem

- `resolve_path()` expands variables, resolves symlinks **before** the jail
  check, rejects NULs, control characters, overlong paths and Windows device
  paths.
- `allowed_roots` confines the **file tools** and the command working
  directory. `denied_roots` (defaults: `~/.ssh`, `~/.aws`, `~/.gnupg`,
  `~/.kube`, `~/.docker`) is checked first.
- The application's own config, token, state, quota and approvals directories
  are **always** protected - the agent cannot read its own token through the
  file tools.
- Reads use `O_NOFOLLOW` and, on Linux, re-validate the opened inode via
  `/proc/self/fd`. Writes are atomic (`mkstemp` + `os.replace`) so a hard link
  to a sensitive file is never clobbered; appends refuse hard-linked files.
- Recursive listing re-checks every entry, skips dot-directories and does not
  follow symlinked directories. All loops are capped.

> **Residual risk:** a TOCTOU race remains if another local process can swap
> paths concurrently, and `run_command` bypasses all of the above. Full
> filesystem isolation requires OS-level sandboxing (a container/VM) or
> `allow_shell: false` plus an unprivileged dedicated user.

### 4.5 Command execution

Two tools execute code: `run_command` (legacy shell string) and `run_argv`
(structured arguments, no shell - prefer it). Both run under the selected
`execution.backend`:

- `auto` (default): uses bubblewrap (`bwrap`) on Linux when a probe proves it
  usable - read-only root filesystem, private user/PID/IPC/UTS/net
  namespaces, private tmpfs `/tmp`, allowed roots bound read-write, denied
  roots shadowed with tmpfs, `--die-with-parent`. If bubblewrap is missing
  or unusable it **fails closed**; there is no silent downgrade.
- `bwrap`: require the sandbox; unavailable -> error.
- `unsafe-direct`: runs as your user with **no OS isolation**; requires the
  explicit `execution.allow_unsafe=true` opt-in. Results report
  `backend` and `isolated` so callers can see which mode ran.

Other controls:

- `check_command` rejects control characters and overlong strings.
- `command_policy.mode`:
  - `denylist` (default) - ~25 catastrophic patterns (`rm -rf /`, `mkfs`,
    `dd of=/dev/...`, `curl | sh`, fork bombs, `shutdown`, `format c:`,
    `vssadmin delete shadows`, `find / -delete`, `iptables -F`, ...), with
    quote/backslash normalisation to catch trivial obfuscation;
  - `allowlist` - **the only real command restriction**: only enumerated
    command prefixes may run;
  - `off` - no filtering (not recommended).
- Custom literal `deny` / `allow` entries.
- Scrubbed environment: every variable matching `MCP_*`, `NGROK_*`,
  `CLOUDFLARE_*`, `TAILSCALE_*`, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`,
  `GITHUB_*`, `SUPABASE_*` or containing `TOKEN`/`SECRET`/`PASSWORD`/
  `API_KEY`/`CREDENTIAL`/`AUTHTOKEN`/`SESSION`/`COOKIE` is removed.
- Timeout kills the **whole process group** (`killpg`), not just the shell.
- stdout/stderr caps, `max_concurrent_commands`, audit of every command.

> **The denylist is a speed bump.** `python -c 'import shutil;
> shutil.rmtree(...)'`, encoded payloads, or any shell construct can bypass
> it. Do not treat it as a security boundary. For real restriction use
> `allowlist` mode, `access shell off`, or the `bwrap` backend. On Windows
> and macOS no OS isolation backend exists in this release: `auto` fails
> closed and only the explicit `unsafe-direct` opt-in runs commands.

### 4.6 Human control & audit

- `approvals.mode`: `off`, `sensitive` (destructive tools + shell), `all`.
  A pending call blocks until `mcp-anywhere approve <id>` on the machine, or
  times out (`mcp-anywhere revoke <id>` cancels it). Each request carries a
  canonical SHA-256 digest of the exact tool + arguments plus the request,
  token and session ids; a decision for different arguments, an already
  consumed decision or a replayed file is refused. The approvals directory
  is protected from the file tools.
- `tools.allow` / `tools.deny`, `read_only`, `quota.max_calls_per_hour`.
- Every call, auth failure, config change, token operation and approval
  decision is a single-line JSON record. Strings are stripped of control
  characters (no log forging), redacted (token URLs, Bearer values,
  `KEY=...`, private keys), length-capped, and the file is `0600` and
  rotated. Records carry `seq`, `prev_hash` and `hash` (SHA-256 over the
  canonical record) so tampering, deletion or reordering is detectable with
  `mcp-anywhere audit --verify`, which exits non-zero on a broken chain.

### 4.7 Persistence & supply chain

- Service files are generated from escaped, validated values only: systemd
  quoting (`%` -> `%%`, control characters removed), `shlex.quote` for cron,
  XML escaping for plists, a `# managed-by-mcp-anywhere-v1` marker so
  uninstall never deletes a unit it did not create.
- Process termination verifies `/proc/<pid>/cmdline` before signalling, to
  avoid killing an unrelated process after PID reuse.
- Tunnel binaries are downloaded only over HTTPS from an allowlisted set of
  hosts, into a private `0700` staging directory, with size caps, optional
  SHA-256 verification; only one regular file is extracted by basename (no
  archive paths, symlinks or devices) and installed with `os.replace()`.
- Tunnel URLs are validated (scheme, no credentials/path/query, valid
  hostname, HTTPS off-loopback) before being written to state or printed.

## 5. Hardening recipes

**Maximum safety (inspection only)**
```bash
mcp-anywhere access profile readonly
mcp-anywhere token --create analyst --scope read --ttl 3600
```

**Useful but confined**
```bash
mcp-anywhere access shell off                 # no shell at all
mcp-anywhere access root add ~/projects
mcp-anywhere access root add /tmp
mcp-anywhere access approvals sensitive
mcp-anywhere access policy allowlist
mcp-anywhere access allow-command "git status"
mcp-anywhere restart
```

**Unattended automation on a disposable machine**
```bash
mcp-anywhere access profile power
mcp-anywhere access rate 120
mcp-anywhere config set quota.max_calls_per_hour 500
```

## 6. What is explicitly NOT guaranteed

- No sandbox, no syscall filtering, no container.
- No protection against a leaked URL, a malicious client, or prompt injection.
- No protection against a local process running as the same user: it can read
  the plaintext recovery token, write an approval decision, or edit config.
- No protection if the machine itself is compromised - rotate is not enough,
  rebuild.
- No end-to-end encryption past the tunnel provider.
- OAuth 2.1 protected-resource metadata, discovery and `WWW-Authenticate`
  scope challenges are not implemented; see [comparison.md](comparison.md).
- No per-tool approval in `off` mode (the default, so connectors work).
- Quotas and rate-limit buckets are per-process and reset on restart.
- `rate_limit_trust_proxy_headers` trusts whatever your local tunnel puts in
  the header; only enable it behind a proxy you control.
- No signature verification or default version pin for downloaded tunnel
  binaries; set `MCP_CLOUDFLARED_SHA256` / `MCP_NGROK_SHA256` in managed
  environments.

See [docs/limitations.md](limitations.md) and
[docs/operations.md](operations.md#incident-response).
