# Architecture & design decisions

MCPANYWHERE is a single Python process. There is no daemon fleet, no database,
no control plane and no telemetry. Everything that can be a local, private,
atomic file is one.

```
                     AI client (ChatGPT / Claude / Cursor / SDK)
                                    | HTTPS
                         your tunnel / reverse proxy
                                    | HTTP to 127.0.0.1
  +--------------------------------------------------------------------------+
  | uvicorn -> Starlette ASGI stack (outermost -> innermost)                    |
  |   RequestContext   request id, timing, generic 500                       |
  |   SecurityHeaders  no-referrer / no-store / CSP / DENY / nosniff         |
  |   HostGuard        Host allowlist + Origin + Sec-Fetch-Site              |
  |   BodyLimit        Content-Length AND streamed bytes                     |
  |   RateLimit        per-client bucket + auth-failure lockout              |
  |   Auth             path token / Bearer -> 404; CallContext(actor, scopes) |
  |   routes           /health, /mcp (Streamable HTTP), /sse                |
  +-------------------------------+------------------------------------------+
                                  |
                    FastMCP -> policy-enabled tools, per-token discovery
                                  |
  +-------------------------------v------------------------------------------+
  | @guarded(tool)  ->  Policy.authorize()  ->  Toolbox method  ->  AuditLogger |
  |   scope check      quota / approval      jail / safe IO    JSONL 0600   |
  +--------------------------------------------------------------------------+
```

## Module map

| Module | Responsibility |
| --- | --- |
| `_version.py` | single source of truth for the version (hatch dynamic version) |
| `config.py` | cross-platform private paths, validated schema, profiles, environment overrides, atomic `0600` IO, state |
| `secrets.py` | token registry: 256-bit values, SHA-256 verification with `hmac.compare_digest`, scopes, expiry, revocation, rotation |
| `security.py` | path jail, self-protection denylist, symlink-resistant IO, command normalisation/policy, redaction, URL validation |
| `audit.py` | structured JSONL events, control-character stripping, secret redaction, rotation, `0600` files |
| `approvals.py` | file-based human-in-the-loop queue that works for a headless service |
| `capabilities.py` | dependency-free `ToolSpec` catalogue, exact scope names and the scope predicate |
| `policy.py` | discovery, scope/policy/quota/approval enforcement, `CallContext` |
| `middleware.py` | pure-ASGI security stack; no framework magic, no spoofable client IP by default |
| `tools.py` | the 13 tool implementations behind one `@guarded` wrapper |
| `server.py` | FastMCP assembly, tool registration, `/health`, Streamable HTTP + SSE + stdio |
| `tunnel.py` | provider detection, supervised child processes, URL discovery, verified binary downloads |
| `service.py` | systemd user / cron fallback / LaunchAgent / Scheduled Task generation |
| `doctor.py` | 30+ self-checks with `OK` / `WARN` / `FAIL`, hints, JSON and `--strict` |
| `presentation.py` | the single framed ASCII wordmark, sections, statuses and colour fallback |
| `cli.py` | two installation paths, lifecycle, access/token/approval/config commands |

`install.sh` / `install.ps1` are thin bootstraps: they install `uv`, a private
Python and the package, then delegate **all** decisions to `mcp-anywhere
install` (auto) or `mcp-anywhere setup` (guided manual). This keeps one policy
engine and one wizard instead of two divergent implementations.

### Output contract

The bootstraps print compact `[BOOTSTRAP]` progress lines only. The Python CLI
owns the single framed wordmark and the sectioned final report
(`PREFLIGHT`, `CONNECTION DETAILS`, `ACCESS GRANTED`, `NEXT COMMANDS`).
`presentation.py` is the only module that defines the wordmark;
`scripts/check_text.py` fails CI if an installer duplicates it or if any
tracked file contains emoji or decorative non-ASCII symbols. ASCII output keeps
logs readable in CI, on Windows consoles and in redirected files; Devanagari is
allowed only for `docs/quickstart-hi.md`.

## Request lifecycle

1. **Transport.** uvicorn binds `127.0.0.1` by default. `RequestContextMiddleware`
   assigns an `x-request-id`, measures duration and converts unexpected
   exceptions into a generic `500` (tracebacks never reach the client).
2. **Browser hardening.** `SecurityHeadersMiddleware` sets
   `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, a restrictive
   CSP, `X-Frame-Options: DENY`, `nosniff`, COOP/CORP and `X-Robots-Tag`.
   This is what keeps a token-bearing URL out of `Referer` headers.
3. **Host / Origin.** `HostGuardMiddleware` consults a live `AllowedHosts` set:
   loopback, provider patterns, your domain, and the hostname the tunnel just
   discovered. Exact hosts, `host:*`, `*.domain` and bracketed IPv6 literals
   are supported. A cross-site `Origin` or `Sec-Fetch-Site: cross-site` is
   rejected. No wildcard CORS is ever emitted.
4. **Size.** `BodyLimitMiddleware` checks `Content-Length` *and* counts streamed
   chunks, so a lying header cannot bypass the cap.
5. **Rate / lockout.** `RateLimitMiddleware` sits **outside** authentication -
   otherwise unauthenticated probes are free. `X-Forwarded-For` is ignored
   unless the TCP peer is loopback **and** the operator enabled
   `rate_limit_trust_proxy_headers`. Auth failures count toward a separate
   lockout.
6. **Auth.** `AuthMiddleware` verifies a path token or `Authorization: Bearer`
   against SHA-256 digests in constant time, returns `404` on failure, logs a
   redacted `auth` event, and sets a `contextvars.CallContext` with the token
   id, scopes, client and request id. The context is inherited by the
   thread-pool workers that execute tools.
7. **MCP.** FastMCP handles `initialize`, `tools/list` and `tools/call` over
   Streamable HTTP (`/mcp`) or SSE (`/sse`). `tools/list` is filtered by the
   request's exact token scopes; stdio has no token and sees all server-enabled
   tools. `/mcp` also accepts a trailing slash. `/health` requires a token by
   default and returns only `{"status":"ok"}` unless `health_detail` is
   explicitly enabled.
8. **Tool gate.** `@guarded` binds the client arguments, calls
   `Policy.authorize()`, executes the implementation, and always writes one
   sanitised `tool_call` audit record with status, duration, request id and
   actor. Errors are converted to short `ToolError` messages; no traceback or
   environment dump reaches the client.

## Two enforcement layers

- **Registration time** (`server.build_mcp`): only `Policy.enabled_tools(["*"])`
  is registered with FastMCP. A tool disabled by `tools.allow/deny`,
  `read_only`, or `allow_shell=false` does not appear in `tools/list` and
  cannot be called.
- **Discovery time** (`server.build_mcp`'s scoped `list_tools` wrapper): the
  active `CallContext` filters the registered tools again, so a scoped client
  sees only the exact tools its token may call.
- **Call time** (`Policy.authorize`): token scope, enabled status, read-only
  and shell rules, hourly quota and human approval are re-checked. Discovery
  is a usability/least-privilege control; authorisation remains at call time.

The order is: `scope -> enabled -> read_only -> shell -> quota -> approval`.
Quotas and rate-limit buckets are in-memory and reset on restart.

## Filesystem & command design

- `resolve_path()` expands variables, resolves symlinks **before** the jail
  check, and refuses NULs, control characters, overlong paths and Windows
  device/UNC paths. `denied_roots` wins over `allowed_roots`.
- The application's own config, tokens, state, quota and approvals directories
  are always protected - the agent cannot read its own token with `read_file`.
- Reads use `O_NOFOLLOW` plus an fd/path re-check; writes use `mkstemp` +
  `os.replace()` so a hard link to a sensitive file is never followed.
- Recursive walks cap directories, entries and bytes; outputs are truncated
  and redacted.
- `run_command` runs a shell as your user with a scrubbed environment, a
  process-group kill on timeout, output caps and a concurrency cap. It is
  **not** confined by the jail. `command_policy.mode=allowlist` is the only
  real command restriction; the denylist is a speed bump.

## Persistence

| Platform | Mechanism | Reboot behaviour |
| --- | --- | --- |
| Linux | `~/.config/systemd/user/mcp-anywhere.service` + `loginctl enable-linger` | starts at boot if linger succeeds, otherwise at login |
| Linux fallback | `@reboot` crontab line with a managed marker | starts ~20 s after boot |
| macOS | `~/Library/LaunchAgents/com.mcpanywhere.agent.plist`, `RunAtLoad` + `KeepAlive` | starts at login, restarted if it exits |
| Windows | logon Scheduled Task, `/RL LIMITED` | starts at logon |

All generated units contain `# managed-by-mcp-anywhere-v1`. Uninstall also
recognises the unpublished `v2` development marker, so an earlier snapshot
leaves no orphaned unit. Only marked files are removed. Values are escaped
for their format (systemd quoting with
`%%` and control-character stripping, `shlex.quote` for cron, XML escaping for
plists). `UMask=0077` / `Umask 63` keeps new files private. PID reuse is
guarded by checking `/proc/<pid>/cmdline` or `ps` before signalling.

The tunnel supervisor is a thread inside the server process, so the OS service
owns one process tree. It restarts the child with bounded exponential backoff,
validates every discovered public URL, and adds the hostname to `AllowedHosts`
at runtime.

## Supply chain decisions

- Python dependencies are declared in `pyproject.toml` with lower and upper
  bounds (`mcp>=1.30,<2`, `uvicorn[standard]>=0.30,<1`) and installed into a
  private venv.
- The bootstrap scripts can verify a source tarball / `uv` archive with
  `MCP_ANYWHERE_SHA256` / `MCP_UV_SHA256`; a tag can be pinned with
  `MCP_ANYWHERE_VERSION`.
- Tunnel binaries come only from an allowlisted HTTPS host set, into a `0700`
  staging directory, with size caps, optional SHA-256 pinning, and extraction
  of one regular file by basename. No signature verification or default version
  pin exists - see [limitations.md](limitations.md).
- CI runs Ruff, Bandit, `compileall`, shell syntax, a 12-cell OS/Python test
  matrix, build/twine checks, installer smoke, PowerShell parsing, CodeQL,
  dependency review and an advisory `pip-audit`.

## Why the SDK's transport security is disabled

`mcp`'s `TransportSecuritySettings` accepts exact hosts and `host:*` only. It
cannot express `*.trycloudflare.com`, `*.ts.net`, bracketed IPv6, or a
hostname learned at runtime, and would return `421` behind normal tunnels. We
pass `enable_dns_rebinding_protection=False` to FastMCP and rely on
`HostGuardMiddleware`, which is a strict superset for this project (Host
wildcards, Origin, `Sec-Fetch-Site`, live updates). This is a deliberate,
tested substitution - not disabled protection.

## stdio transport

`mcp-anywhere stdio` builds the same `FastMCP` with the same policy and tools
but no uvicorn, token, tunnel or HTTP middleware. It is a permanent local MCP
registration with zero network exposure. Auditing is disabled for stdio by
default (`NullAudit`) so nothing is written to stdout except MCP frames.

## Tests

`tests/` isolates `HOME`, config and data directories for every run and covers
configuration validation, token rotation/scopes, path and command policy,
approval queues, audit redaction/rotation, service-file generation, CLI
commands, and real uvicorn + MCP client sessions over Streamable HTTP, Bearer
and SSE. See [CONTRIBUTING.md](../CONTRIBUTING.md) for the local commands.
