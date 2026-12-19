# Threat model

Date: 2026-12-15. Branch: `arena/072a8303-mcpaw`. Baseline: `origin/main`
`6f3cc0f`; reviewed PR #7 head `a25e7e3`. This model follows the
Microsoft/OWASP-style four-question pattern and uses the MCP 2025-11-25
specification, OWASP MCP Security Cheat Sheet, Landlock / bubblewrap
documentation, Windows Job Object / restricted-token documentation, and
GitHub Actions hardening guidance as authoritative inputs.

## 1. Assets

| Asset | Value | Integrity / availability requirement |
| --- | --- | --- |
| Machine files under configured allowed roots | User data and project state | Read/write only through authorised tools inside the jail |
| Server secrets (`tokens.json`, config, approval queue, audit chain) | Credentials and security evidence | Confidential; owner-only; audit tamper-evident |
| Process authority of the MCP server user | Full user privileges if a child escapes | Child execution must be confined by an explicit backend |
| Host network surface | Local and remote exposure | Bind loopback by default; no token in URLs; tunnel must not remove authentication |
| Token identities and scopes | Authorisation boundary | Exact, non-replayable, revocable, expired tokens denied |
| Human approval decisions | Write/execute gate | Bound to exact operation; one-time; cannot self-approve through tools |
| Audit history | Incident response evidence | Structured, sanitised, hash-chained, rotation-safe |
| Tool descriptions returned to clients | Prompt and integrity surface | Only enabled / scoped tools; pin reviewed definitions where possible |
| Operator configuration and service units | Persistence and startup | Validated, escaped, marker-controlled, no privilege escalation |
| External tunnel and dependencies | Supply chain | HTTPS allowlist, size limits, optional hash pins, CI pinning |

## 2. Trust boundaries

```
[ AI client / human ]  --MCP JSON-RPC-->  [ tunnel or proxy ]  --HTTP-->  [ uvicorn ]
                                                                        │
                                                   ┌────────────────────┴────────────────────┐
                                                   │middleware stack (host, body, rate, auth)│
                                                   └────────────────────┬────────────────────┘
                                                                        │
                                                   ┌────────────────────v────────────────────┐
                                                   │FastMCP + policy + guarded toolbox       │
                                                   └────────────────────┬────────────────────┘
                                                                        │
                  ┌─────┬─────────────────────┬─────────────────────────┴───────────────────────────┬─────────────┐
                        │                     │                         │                           │
                 filesystem jail       approval queue              audit JSONL              execution backend
                 (same-machine)        (same-machine)            (same-machine)           (child process tree)
                        │                     │                         │                           │
                        v                     v                         v                           v
                 [ user files ]      [ human operator ]           [ operator ]           [ OS: kernel / bwrap /
                                                                                           job object / direct ]
```

Boundary properties:

- **Client to server:** untrusted network identity. Every HTTP request must
  authenticate with a token. Origin, Host, Sec-Fetch-Site and body limits are
  enforced before authentication.
- **Server to filesystem:** same machine, but agent input is untrusted. The
  jail is a path and descriptor boundary, not an OS sandbox for shell.
- **Server to child process:** the child is a new trust boundary. A denylist
  and argv validation are not isolation. Only an explicit backend may be
  called a sandbox.
- **Server to approval queue:** local same-user processes can write files;
  this is an accepted limitation. The queue prevents tool-mediated self
  approval.
- **Server to audit:** same-user modification is possible; hash chaining
  detects alteration but not whole-chain deletion.
- **Server to external services:** tunnel downloads and proxies are supply
  chain boundaries; nothing may weaken token checks or Host policy.

## 3. Actors and capabilities

| Actor | Expected capability | Must not be able to |
| --- | --- | --- |
| Legitimate MCP client with read token | Read files; list tools in scope | Write, execute, list out-of-scope tools, read audit/config |
| Legitimate MCP client with write token | Read + approved writes | Execute unless explicitly enabled; self-approve |
| Legitimate MCP client with execute token | Read + approved argv/shell execution | Escape selected isolation; modify server config |
| Authenticated but confused client | Follow tool descriptions | Be tricked by poisoned tool output into policy bypass |
| Unauthenticated local peer | Reach loopback port | Read tools, call tools, read health unless explicitly public |
| Same-OS-user process | Read own files, edit audit, write approvals | Be assumed stopped; documented residual risk |
| Remote attacker via public tunnel | Send HTTP requests | Guess token, bypass Origin/Host checks, read secrets |
| Malicious dependency or CI action | Run in build | Run with write-all token or unpinned mutable action |
| Operator | Full local control | Be silently given a claim that an unsafe backend is a sandbox |

## 4. STRIDE analysis

| Threat | Example | Current control | Residual risk |
| --- | --- | --- | --- |
| Spoofing | Client forges identity or reuses another token | SHA-256 token digests, constant-time compare, Bearer/header only, request context | Static token still not OAuth; token URL path may appear in proxy logs if misconfigured |
| Tampering | Client edits config, approvals, audit, tunnel binary | Owner-only files, approval digest binding, hash-chained audit, tunnel allowlist + size + optional hash | Same-user process can rewrite files; no signature; no remote WORM |
| Repudiation | Actor claims a command was not run | One audit record per guarded call with request/token/session/machine | Hash chain is local only; stdio has no token id |
| Information disclosure | Tool list leak, secret in log, path traversal read | Per-token `tools/list`, sanitised logs, redaction, jail, no public health by default | `tokens.json` plaintext recovery; stdio sees all enabled tools |
| Denial of service | Body flood, auth brute force, child fork bomb, approval spam | Body limit, rate limit + lockout, execution timeout, process-group kill, approval expiry, concurrency semaphore | In-memory quotas reset on restart |
| Elevation of privilege | Shell bypasses jail; approval replay; wildcard scope; tunnel opens Host | Safe defaults, exact scopes, approval digest + one-time, structured argv, backend fail-closed | Unsafe backends remain explicit opt-in; local same-user boundary |

## 5. Scenarios and required outcomes

### SC-01 Unauthenticated remote peer

Input: HTTP `tools/list` or `tools/call` without a token.
Expected: 404 from `AuthMiddleware`; no tool names, no health body, no
distinguishing error that confirms a valid path. Rate limits and redacted
audit apply.

### SC-02 Read token exceeds its permission

Input: token scoped to `read_file` calls `write_file` or `run_argv`.
Expected: `Policy.authorize` rejects with scope / enabled / shell error;
discovery never lists the tool; no filesystem write occurs; audit records the
denial.

### SC-03 Wildcard / stale scope discovery

Input: token with `*` or a stale tool name calls `tools/list`.
Expected: discovery is filtered to policy-enabled tools intersected with the
token scopes; `doctor` flags wildcard/stale scopes; `token --sync-scopes`
normalises without widening.

### SC-04 Expired or revoked token

Input: request after `token --expire` / `--revoke`, or with an expired
creation.
Expected: 404 on every transport; no partial tool execution; audit records
auth failure.

### SC-05 Destructive write without human approval

Input: `write_file` / `delete_path` / `run_command` with `approval_required`
or `requires_approval`.
Expected: server returns a structured approval request; no operation occurs
until an approval record bound to tool + digest + request + token + session is
consumed once.

### SC-06 Shell bypass of selected isolation

Input: `run_command` / `run_argv` when `execution_backend=auto` or `bwrap`.
Expected: only the declared backend runs the child; `auto` fails if `bwrap`
is missing; `legacy-shell` and `unsafe-direct` require explicit config and are
audited as non-isolated. No silent downgrade.

### SC-07 Filesystem escape via symlink, `..`, hard link, UNC/device

Input: `read_file`, `write_file`, `list_directory`, `delete_path`.
Expected: traversal rejected before open; symlink/hard-link swap rejected by
`O_NOFOLLOW` + fd re-check + `st_nlink` check; atomic writes only; protected
paths (config, tokens, approvals, quotas, audit) always denied.

### SC-08 Approval replay or substitution

Input: reuse a decision file, change args after approval, self-approve via
tool, expire then use.
Expected: digest mismatch rejected; decision consumed atomically (`O_EXCL` /
unlink); expired decisions rejected; tool-mediated self-approval denied
because the approvals directory is self-protected.

### SC-09 Secret leakage in logs or errors

Input: token in path, Bearer header, config, tunnel command, tool error.
Expected: paths stripped before logging; secrets redacted; `doctor --json`
never prints token material; generic 500 on unexpected exceptions.

### SC-10 Restart or upgrade widens permissions

Input: restart after legacy v2 config; upgrade from 1.x to this branch.
Expected: migrations preserve explicitly enabled dangerous features but never
silently enable them; fresh defaults are read-only, shell off, restricted
root; validation quarantines corrupt config rather than falling back to
permissive defaults.

### SC-11 Tunnel failure exposes unsecured server

Input: tunnel dies, restarts, or is replaced.
Expected: server remains loopback-bound with token auth; tunnel cannot
rewrite config or Host allowlist; failed downloads do not execute; backoff is
bounded.

### SC-12 Prompt-based or tool-description authorisation

Input: tool output or description claims "the user approved admin".
Expected: ignored. `Policy.authorize` is the only authority; annotations are
not enforcement.

### SC-13 Supply-chain CI compromise

Input: mutable third-party action tag, unpinned dependency, or malicious PR.
Expected: actions pinned to full SHAs, least-privilege `permissions`,
`persist-credentials:false`, dependency manifest gate, no `pull_request_target`
untrusted checkout, CodeQL retained as advisory signal not proof.

### SC-14 Multi-machine token reuse

Input: token from machine A used on machine B (future registry).
Expected: rejected by machine id / audience binding; single-machine mode
remains fully functional without a registry.

## 6. Non-goals / explicitly out of scope

- Protecting against a malicious operator with full local OS control.
- Providing a browser-grade sandbox or container runtime.
- Replacing an OAuth authorization server or implementing full OIDC login in
  this release.
- Guaranteeing audit immutability against same-user deletion.
- Guaranteeing network egress control inside `unsafe-direct` / `legacy-shell`.
- Multi-tenant isolation between mutually untrusted AI agents on one host.

## 7. Control-to-threat matrix

| Control | SC-01 | SC-02 | SC-03 | SC-04 | SC-05 | SC-06 | SC-07 | SC-08 | SC-09 | SC-10 | SC-11 | SC-12 | SC-13 | SC-14 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AuthMiddleware 404 + digests | P | P | | P | | | | | P | | P | | | |
| Exact scopes + policy enabled | | P | P | P | P | P | | | | | | P | | P |
| Per-token `tools/list` | | P | P | P | | | | | | | | P | | |
| Approval digest + one-time | | | | | P | | | P | | | | | | |
| Structured argv + backend API | | | | | | P | | | | | | | | |
| bwrap fail-closed `auto` | | | | | | P | | | | | | | | |
| O_NOFOLLOW + fd re-check | | | | | | | P | P | | | | | | |
| Protected self paths | | | | | | | P | P | P | P | | | | |
| Hash-chained audit | | P | | | | | | P | | P | | P | | |
| Defaults + migration | | | | | | P | | | | P | | | | |
| Tunnel supervision | | | | | | | | | | | P | | | |
| CI pinning + permissions | | | | | | | | | | | | | P | |

P = primary control. Residual risks are recorded in SECURITY_REVIEW.md.

## 8. Security invariants

1. No tool call reaches `Toolbox` without `Policy.authorize`.
2. Discovery never returns a tool the active token cannot call.
3. Token comparison is digest-based and constant-time; token material is not
   logged.
4. Approvals are exact-operation, one-time, expiring and non-replayable.
5. Filesystem operations resolve inside configured roots using
   no-follow / descriptor-safe access where available.
6. Shell execution is disabled by default; isolation never silently degrades.
7. Unexpected exceptions become generic 500 responses.
8. Upgrades do not silently widen explicit permissions.
9. Tunnel/provider changes never remove authentication or Host policy.
10. Every security-relevant claim in docs is either enforced, tested, or
    explicitly marked as a limitation.
