# MCPANYWHERE architecture

Status: reviewed against `main` commit `6f3cc0f` (version 2.0.0) and PR #7 head
`a25e7e3` (version 1.0.0) on 2026-12-15. This document describes the target
architecture after the engineering work in this branch. It distinguishes what
is implemented, what is inherited, and what is deliberately deferred.

## 1. System purpose and trust model

MCPANYWHERE is a single-machine, single-process MCP server that exposes a
policy-controlled subset of one computer to an authorised MCP client. It is not
a multi-tenant control plane, a hosted MCP registry, or an OAuth
authorisation server by default.

The operator owns the machine, the configuration, the token registry and the
service manager. The AI client is untrusted with respect to authorisation:
every tool call is re-checked server-side. Tool output is data, never an
instruction source for the policy engine. See THREAT_MODEL.md.

Authoritative requirements used here:

- MCP 2025-11-25 Streamable HTTP: validate `Origin`, bind loopback locally,
  authenticate connections, and support protocol version negotiation.
  [MCP transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- MCP 2025-11-25 authorization: OAuth 2.1 is optional, but if used it requires
  RFC 9728 Protected Resource Metadata, RFC 8414 / OIDC discovery, PKCE and
  resource-audience validation.
  [MCP authorization](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/basic/authorization.mdx)
- OWASP MCP Security Cheat Sheet: treat tool descriptions and outputs as
  untrusted, validate inputs, pin reviewed tool definitions, use scoped
  credentials, and require human approval for sensitive operations.
  [OWASP MCP](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
- Linux Landlock and bubblewrap: unprivileged process isolation is possible,
  but the calling framework must define the policy; Landlock is additive and
  inherited by children; bubblewrap is a toolkit, not a ready-made policy.
  [Landlock](https://www.kernel.org/doc/Documentation/userspace-api/landlock.rst),
  [bubblewrap](https://github.com/containers/bubblewrap)
- Windows Job Objects, restricted tokens and AppContainer provide resource
  limits and process isolation, but are not equivalent to Linux namespaces.
  [Job Objects](https://learn.microsoft.com/en-gb/windows/win32/procthread/job-objects),
  [Restricted Tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens),
  [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
- macOS `sandbox-exec` / Seatbelt is deprecated and App Sandbox requires code
  signing and entitlements; no equivalent unprivileged CLI isolation is
  claimed here.
- Python `os.open` with `O_NOFOLLOW`, `dir_fd` and descriptor-relative
  operations are the basis for TOCTOU-resistant filesystem access.
  [Python os](https://docs.python.org/3/library/os.html),
  [open(2)](https://man7.org/linux/man-pages/man2/open.2.html)

## 2. High-level component diagram

```
┌───────────────────┐        HTTPS / token URL         ┌──────────────────────┐
│ AI / MCP client   │ ────────────────────────────────> │ tunnel or local HTTP │
│ ChatGPT / Claude  │ <──────────────────────────────── │ reverse proxy        │
│ Cursor / SDK      │        JSON-RPC / SSE             └──────────┬───────────┘
└───────────────────┘                                             │
                                                                  v
┌───────────────────────────────────────────────────────────────────────────┐
│ uvicorn -> pure ASGI middleware stack (outermost -> innermost)           │
│                                                                          │
│ RequestContext      request id, timing, generic 500                      │
│ SecurityHeaders     no-referrer, no-store, CSP, DENY, nosniff             │
│ HostGuard           Host allowlist + Origin + Sec-Fetch-Site              │
│ BodyLimit           declared Content-Length AND streamed bytes            │
│ RateLimit           per-client bucket + auth-failure lockout             │
│ Auth                path token / Bearer -> 404, exact scopes + identity   │
└───────────────────────────────────────────────────────────────────────────┘
                                  │
                                  v
┌───────────────────────────────────────────────────────────────────────────┐
│ FastMCP: initialize, tools/list, tools/call                               │
│   - registers only policy-enabled tools                                  │
│   - filters tools/list again using the request's exact token scopes      │
│   - Streamable HTTP /mcp, legacy SSE /sse, and stdio                      │
└───────────────────────────────────────────────────────────────────────────┘
                                  │
                                  v
┌───────────────────────────────────────────────────────────────────────────┐
│ @guarded(tool) -> Policy.authorize() -> Toolbox method -> AuditLogger     │
│   scope check     quota/approval      jail/safe IO      hash-chained JSONL│
└───────────────────────────────────────────────────────────────────────────┘
                                  │
                 ┌────────────────┴────────────────┐
                 │                                 │
                 v                                 v
       ┌──────────────────┐          ┌────────────────────────┐
       │ filesystem engine│          │ execution backend API  │
       │ O_NOFOLLOW, fd   │          │ argv, cwd, env, limits │
       │ atomic writes    │          │ bwrap / direct / shell │
       └──────────────────┘          └────────────────────────┘
```

## 3. Module dependency map

```
_version.py
presentation.py        ASCII output only; no security decisions
capabilities.py         ToolSpec catalogue, exact scope names, scope predicate
config.py              validated schema, profiles, migration, private paths
    │                       │
    ├──> secrets.py <───────┘  token registry, exact scopes, rotation
    │       │
    │       ├──> middleware.py  auth context, host guard, limits, headers
    │                  │
    │                  ├──> policy.py  authorization, quotas, approvals
    │                          │
    │                          ├──> approvals.py  one-time digest-bound queue
    │                          └──> tools.py       filesystem + execution tools
    │                                   │
    │                                   ├──> execution.py  backend interface
    │                                   └──> security.py jail, redaction, URL
    │
    ├──> audit.py             hash-chained JSONL, redaction, rotation
    ├──> tunnel.py            supervised provider, verified downloads
    ├──> service.py           systemd / launchd / schtasks / cron
    ├──> doctor.py            machine-readable diagnostics
    │
    ├──> cli.py               install / setup / access / token / doctor
    └──> server.py            FastMCP assembly and per-token discovery
```

`capabilities.py` is dependency-free so `secrets.py` can mint exact scopes
without importing `policy.py` (which would be circular). `execution.py` does
not import `tools.py`; the request object carries the already-scrubbed
environment and validated paths.

## 4. Request lifecycle

1. A client connects over Streamable HTTP, legacy SSE, or stdio.
2. `RequestContextMiddleware` assigns a request id and converts unexpected
   exceptions into a generic 500.
3. `SecurityHeadersMiddleware` sets `Referrer-Policy: no-referrer`,
   `Cache-Control: no-store`, CSP, frame denial and `nosniff`.
4. `HostGuardMiddleware` validates Host, Origin and `Sec-Fetch-Site`. This
   satisfies the MCP transport requirement while supporting wildcard tunnel
   hostnames that the SDK's exact-host guard cannot express.
5. `BodyLimitMiddleware` checks both declared and streamed body sizes.
6. `RateLimitMiddleware` applies per-client buckets and an auth-failure
   lockout. Proxy headers are ignored unless a loopback peer and explicit
   operator opt-in are present.
7. `AuthMiddleware` verifies a URL-path token or `Authorization: Bearer`
   against SHA-256 digests in constant time. It returns 404 on failure,
   records a redacted auth event, and sets `CallContext` with token id,
   exact scopes, client, request id and session id.
8. FastMCP handles `initialize`, `tools/list` and `tools/call`. `tools/list` is
   filtered by the active token's exact scopes. stdio has no token and sees
   all server-enabled tools.
9. `@guarded` calls `Policy.authorize()` again at execution time. Discovery is
   a usability and least-privilege control, not the authorisation boundary.
10. The tool implementation runs, and one sanitised, hash-chained audit
    record is written with status, duration, request id, token id, session id
    and machine id.

## 5. Authentication lifecycle

- Tokens are 256-bit `secrets.token_urlsafe(32)` values.
- The registry stores SHA-256 digests, exact tool scopes, expiry, revocation,
  last-used time and a primary flag. A plaintext recovery copy is retained
  only because URL-only clients cannot send a static header; this is a
  documented accepted limitation. OS keychain integration and removing the
  plaintext copy are roadmap items.
- New primary tokens receive exact tool-name scopes derived from the active
  policy. Secondary tokens default to `read`. `*` is accepted only for
  explicit operator overrides and is flagged by `doctor`.
- `token --rotate`, `token --sync-scopes`, `token --revoke` and `access`
  changes keep credentials aligned with policy without widening permissions.
- Expired and revoked tokens are rejected on every request.
- Auth failures are throttled and audited; token-bearing paths are stripped
  before logging.

OAuth 2.1 is not implemented in this release. Implementing it correctly
requires RFC 9728 metadata, authorization-server discovery, PKCE, resource
indicators, audience validation and short-lived access tokens. A partial
proprietary substitute would be misleading, so it remains an explicit gap.

## 6. Authorization lifecycle

Every operation passes through `Policy.authorize()`:

```
scope -> enabled tool -> read-only -> execution allowed -> quota -> approval
```

- Registration time: `server.build_mcp()` registers only policy-enabled
  tools.
- Discovery time: `tools/list` is filtered per token.
- Call time: exact tool scope, enabled status, read-only mode, execution
  gate, quota and human approval are re-checked.
- Quotas are currently in-memory and per-process; persistent cross-process
  accounting is a remaining reliability gap.
- Approvals are bound to tool name, canonical argument digest, request id,
  token id, session id, creation time and expiration. Decisions are one-time
  and non-replayable.

## 7. Tool registration and execution

Tool metadata lives in `capabilities.py`. Each `ToolSpec` declares group,
required scope, description, destructive / shell / read-only hints, and
open-world hints. `Toolbox` methods are wrapped with `@guarded`. No tool may
bypass `Policy.authorize()`.

Filesystem tools use `security.safe_open_read_fd()`, `O_NOFOLLOW`, fd
re-validation, `mkstemp` + `os.replace()`, hard-link checks, recursive caps
and output truncation. Own config, token, state, quota and approval paths
are always protected.

Execution is separated into a typed backend interface:

```
ExecutionRequest(argv, cwd, env, timeout, writable_roots, network, limits)
        |
        +--> auto: bwrap on Linux if available; otherwise fail safely
        +--> bwrap: mount namespace, PID/network/IPC/UTS isolation, no shell
        +--> unsafe-direct: structured argv, no OS isolation, explicit opt-in
        +--> legacy-shell: arbitrary shell string, explicitly dangerous
```

The legacy `run_command` shell string remains only for compatibility and is
disabled by default. `run_argv` is preferred: structured argv, no shell
metacharacter interpretation, explicit backend selection. If the selected
isolation backend is unavailable, execution fails rather than silently
downgrading.

## 8. Approval workflow

`ApprovalQueue.request()` writes a pending record with a canonical argument
digest. `approve` / `deny` create a decision file with `O_EXCL` semantics so
only the first decision can win. `request()` consumes and deletes the decision
file, making approvals one-time. A changed argument digest invalidates the
pending approval. The approvals directory is in `self_protected_paths`, so an
agent cannot approve its own operation through an ordinary tool call. A local
same-user process can still write decision files; that is documented as an
accepted limitation, not a security boundary.

## 9. Token storage, audit logging and observability

`AuditLogger` writes single-line JSONL with sanitised strings, secret
redaction, rotation and `0600` files. Each record includes `seq`, `prev_hash`
and `hash`; `verify_chain()` recomputes the chain and detects tampering or
deletion. `doctor --json` reports health, tunnel, service, authentication,
permission, approval, process and capacity checks. A local dashboard is not
included because it would add an unauthenticated attack surface.

## 10. Tunnel supervision and service persistence

`tunnel.py` detects stable providers, downloads binaries only from allowlisted
HTTPS hosts with size caps and optional SHA-256 pins, validates public URLs,
adds the hostname to `AllowedHosts` at runtime and supervises the child with
bounded backoff. `service.py` writes systemd user units, LaunchAgents,
Scheduled Tasks or a cron fallback with a managed marker and escaping. Units
from the unpublished v2 development snapshot are still recognised for cleanup.
Tunnel failure does not widen the Host allowlist or remove authentication.

## 11. Installation, upgrade and failure recovery

`install.sh` / `install.ps1` are thin bootstraps: private `uv`, private Python,
private venv, then delegation to `mcp-anywhere install` or `setup`. The Python
CLI owns the single wordmark and the structured report. Configuration is
validated and migrated; corrupt files are quarantined. Upgrades never widen
explicit permissions: a legacy config that explicitly enabled shell or
writes keeps that choice, while a fresh install receives the safe defaults.

Failure recovery includes corrupt-config quarantine, bounded tunnel retry,
process-group termination on timeout, approval expiration, service restart,
token rotation and `doctor --strict`. Crash-consistent quota accounting and
remote audit forwarding are not implemented.

## 12. Cross-platform compatibility

| Area | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Service | systemd user + linger / cron | LaunchAgent | Scheduled Task |
| Filesystem | O_NOFOLLOW, fd re-check | O_NOFOLLOW where available | device/UNC path rejection |
| Execution isolation | bubblewrap backend available when installed | no supported unprivileged CLI backend in this release | no Job Object / AppContainer backend in this release |
| Safe default | execution disabled | execution disabled | execution disabled |
| Explicit unsafe fallback | `unsafe-direct` / `legacy-shell` | `unsafe-direct` / `legacy-shell` | `unsafe-direct` / `legacy-shell` |

No equivalent isolation is claimed across platforms. When a platform cannot
provide the requested backend, `auto` fails safely unless the operator
explicitly selects an unsafe backend.

## 13. Multi-machine architecture (design only)

A future deployment may contain several independently authorised machines.
Each machine must have a unique machine id, unique credentials, independent
policy, independent audit history, health status and revocation capability.
No shared master token may be used. This release implements a local machine
id and includes it in audit records; it does not introduce a distributed
registry, connection broker, or control plane. The single-machine path remains
the reliable baseline.

## 14. Testing coverage

The suite covers configuration validation and migration, exact token scopes,
expiry / revocation / rotation, per-token discovery over HTTP and SSE, path
jail and symlink / hard-link cases, command denylist and argv validation,
approval digest / replay / one-time behaviour, audit hash-chain integrity,
service unit escaping, tunnel URL and archive handling, CLI commands,
repository text policy, and real uvicorn + MCP client sessions. Platform CI
runs Linux, macOS and Windows. Isolation backends are tested at the command
construction and fail-safe selection level; a real bubblewrap execution test
requires `bwrap` on the runner and is skipped when unavailable.
