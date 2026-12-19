# Security review

Date: 2026-12-15. Branch: `arena/072a8303-mcpaw`. Baseline: `origin/main`
`6f3cc0f` (version 2.0.0). PR #7 head: `a25e7e3` (version 1.0.0). Scope:
full repository audit, PR #7 diff `/tmp/pr7.diff` (4,465 lines / 51 files),
CI logs, local source and standards research. This review is evidence-based and
does not treat CodeQL passing as proof of safety.

## 1. Verification status

| Claim | Evidence | Verdict |
| --- | --- | --- |
| `main` is the authoritative baseline | `origin/main` fetched; `6f3cc0f` merge PR #1, version 2.0.0, 68 files; no changes made to `main` | Confirmed |
| PR #7 is a substantial safe-defaults improvement | `a25e7e3` changes exact primary scopes, read-only secondary default, per-token `tools/list`, hidden health, 1.0.0 versioning, single presentation owner, docs and repository tests | Confirmed |
| PR #7 is production-ready | PR body unchecked validation boxes; Windows tests fail; Dependency Review fails; CodeQL passing only means no detected CodeQL finding | Not confirmed |
| PR #7 local tests pass | Previous run: `PYTHONPATH=src .venv/bin/python -m pytest` -> 202 passed on Linux | Confirmed on Linux only |
| PR #7 CI is green | Run `49474236573`: Ubuntu 3.10-3.13 pass; Windows 3.10-3.13 fail; macOS pending at check time. Dependency Review run `49474236580` job `152301812321` fails | Disproven |
| `shell=True` with a command denylist is a sandbox | `tools.run_command` uses `shell=True`, scrubbed env, process-group kill and timeout; no OS isolation | Disproven; denylist is not a sandbox |
| A filesystem allowlist is a shell sandbox | `security.py` path validation applies only to filesystem tools; shell process is unrestricted | Disproven |
| Static tokens are OAuth 2.1 | MCP 2025-11-25 authorization requires RFC 9728 metadata, discovery, PKCE, resource indicators and audience checks when OAuth is used | Disproven |
| Approval records are non-replayable in `a25e7e3` | `ApprovalQueue.request` matches decision by id and `decision == "approve"`; pending removed in `finally`; no canonical argument digest, session id or one-time decision claim | Not confirmed |
| Linux isolation can be assumed available | Local probe: `bwrap` absent, `landlock` CLI absent, `prctl` module absent; Python 3.11.2 on Linux 6.1.158+ | Not confirmed |
| Cross-platform equivalent isolation can be claimed | Windows Job Objects / restricted tokens / AppContainer and macOS deprecated Seatbelt / signed App Sandbox are different mechanisms; no implemented backend here | Not confirmed |

## 2. Confirmed defects in PR #7

### SR-01: Windows environment list test uses POSIX separator

- Location: `tests/test_config.py:71`; source `config._env_overrides()` uses
  `raw.split(os.pathsep)`.
- Observed: `MCP_ANYWHERE_ALLOWED_ROOTS=/a:/b` returns `['/a:/b']` on Windows
  where `os.pathsep` is `;`, failing the assertion `['/a', '/b']`.
- Impact: platform CI fails; no production security impact.
- Correction: use `os.pathsep.join(('/a','/b'))` and convert POSIX-looking
  inputs to `Path` so Windows paths remain valid.
- Regression: updated `test_env_overrides` runs on Linux, macOS and Windows.

### SR-02: Windows `pwd` output test depends on Git Bash path spelling

- Location: `tests/test_tools.py:149`; source `tools.run_command` returns a
  structured `cwd` field but the test asserts `pwd` stdout contains the native
  Windows path.
- Observed: Git Bash reports `/c/Users/...`; the test expects `C:\Users\...`.
- Impact: platform CI fails; no production security impact.
- Correction: assert the structured `cwd` field using `os.path.normcase`, or
  skip only the locale-dependent stdout comparison.
- Regression: updated `test_run_command_cwd_defaults_to_jail` is
  platform-independent.

### SR-03: Dependency Review is a failing, non-enforcing gate

- Location: `.github/workflows/dependency-review.yml`; repository settings.
- Observed annotation: "Dependency review is not supported on this repository.
  Please ensure that Dependency graph is enabled"; `security_and_analysis:null`;
  dependency graph status and compare endpoints return 404. An attempt to
  enable it with the available GitHub token returned HTTP 403 "Resource not
  accessible by integration".
- Impact: security CI is permanently red and does not actually review
  dependency changes. Node.js 20 actions also emit deprecation warnings.
- Correction: pin all third-party actions to full commit SHAs, add
  least-privilege `permissions`, add `persist-credentials: false`, and replace
  the unavailable remote dependency-review job with a local, deterministic
  manifest gate plus advisory `pip-audit`. Keep the workflow's failure
  semantics. Do not silently mark the check as passing when the required
  repository setting is absent.
- Regression: YAML parse, a dedicated workflow-policy test, and a documented
  CI run are required.

### SR-04: Shell execution has no OS isolation

- Location: `src/mcp_anywhere/tools.py::run_command`, `Policy.authorize`,
  `config.py` defaults.
- Observed: shell enabled in v2 defaults; PR #7 tightened scopes but retained
  `shell=True`. Scrubbed environment and command denylist reduce accidental
  exposure but do not confine filesystem, network, process, or IPC operations.
- Impact: an approved shell command runs with the server user's full OS
  authority. This is a design limitation, not a claimed exploit.
- Correction: safe fresh-install defaults disable shell; introduce an
  execution-backend abstraction; prefer structured `argv`; implement a Linux
  bubblewrap backend with read-only system mounts, a private PID/IPC/UTS
  namespace, no network by default, writable roots only, process limits and
  `--die-with-parent`; `auto` fails closed when unavailable. Unsafe direct and
  legacy shell backends require explicit opt-in and are audited.
- Regression: unit tests for backend selection, argv construction, unsafe
  opt-in, fail-closed behaviour and shell-off default; optional real `bwrap`
  integration test skipped when unavailable.

### SR-05: Approval records are not bound to an exact operation

- Location: `src/mcp_anywhere/approvals.py::ApprovalQueue.request`.
- Observed: decision lookup matches only `id` and `decision == "approve"`;
  pending payload includes tool and sanitized args but no canonical digest,
  session id, token id, one-time claim or revocation mechanism.
- Impact: an approval decision can be reused or substituted within the
  queue's filesystem trust boundary; changed arguments are not cryptographically
  tied to the approval. A local same-user process remains outside the
  enforceable boundary in both versions.
- Correction: bind approvals to tool, canonical arg digest, request id,
  token id, session id, creation and expiry; write pending decisions with
  `O_EXCL`; consume decisions atomically once; add `approve --request` and
  explicit `revoke`; protect the approvals directory from all tools.
- Regression: replay, changed-args, one-time consumption, expiry, revocation,
  and digest-canonicalisation tests.

### SR-06: Audit records are not tamper-evident

- Location: `src/mcp_anywhere/audit.py::AuditLogger`.
- Observed: structured, sanitised, rotating `0600` JSONL with no hash chain or
  signature.
- Impact: a local same-user attacker can edit or delete records without
  detection. This is a design limitation, not a remote vulnerability.
- Correction: add per-record sequence, previous hash and SHA-256 record hash;
  expose `audit --verify`; rotate atomically; keep the guarantee local and
  explicitly state that no remote / signed / append-only WORM storage exists.
- Regression: append, verify, tamper, truncation and rotation tests.

### SR-07: No execution-time identity beyond request / actor / client

- Location: `middleware.AuthMiddleware`, `policy.CallContext`.
- Observed: no session, device, token-id, or machine-id binding in `a25e7e3`;
  no active-session revocation.
- Impact: approval and audit records cannot be bound to a stable session;
  revocation affects subsequent HTTP requests but cannot terminate an
  already-running long operation.
- Correction: derive an opaque session id from the SDK's `Mcp-Session-Id` or
  an `X-MCPANYWHERE-Session` header (never from client-supplied identity as
  authority), include token id and session id in context, audit and approvals,
  and document that running operations are not preempted.
- Regression: middleware context, approval binding, per-session audit, and
  revocation-on-next-request tests.

### SR-08: Filesystem jail uses path-based checks with TOCTOU exposure

- Location: `src/mcp_anywhere/security.py`, `tools.py` filesystem operations.
- Observed: `resolve()` plus `commonpath()` validation followed by later
  path-based operations; symlinks are rejected but a concurrent local writer
  can swap components between check and use.
- Impact: in the same-user / multi-process threat model, a path swap can
  redirect an operation outside the intended root. This is a confirmed design
  limitation; no remote exploit is claimed.
- Correction: use `O_NOFOLLOW`, `dir_fd` component walking, fd `fstat`
  re-validation, `O_EXCL` creation, atomic `mkstemp` + `os.replace`, and hard
  link detection. Fall back conservatively where descriptor APIs are absent.
- Regression: symlink, `..`, hard link, UNC / device path, case-insensitive
  path, race simulation and protected-path tests.

## 3. Inherited PR #7 improvements preserved

- Exact tool-name scopes for the primary token; `read` default for secondary
  tokens; `admin` normalised to exact tools on load.
- Per-token `tools/list` over HTTP and SSE; global discovery no longer leaks
  tool names to a read-only token.
- Hidden `/health` by default, with explicit `health_public` opt-in.
- `token --sync-scopes` and `access` mutations keep primary scopes aligned
  with policy.
- Single ASCII presentation owner, 1.0.0 version, `BOOTSTRAP` installers,
  text-policy tests and expanded documentation.
- `doctor` scope diagnostics and the dependency-free `capabilities.py`
  catalogue.
- Previously validated pure-ASGI middleware stack, token digest comparisons,
  secret redaction, tunnel supervision, service units and process-tree kill.

## 4. Fixed in this engineering pass

Executed on Linux (Python 3.11.2, kernel 6.1.158+) in this workspace unless
noted. Full-suite command: `PYTHONPATH=src .venv/bin/python -m pytest` ->
**239 passed, 1 skipped** (the skipped test is the real bubblewrap
integration test; `bwrap` is not installed here). Platform verification for
the Windows fixes runs in the GitHub Actions matrix.

| ID | Commit | Fix | Test evidence |
| --- | --- | --- | --- |
| SR-01 | `fc26290` | Tests use `os.pathsep.join(("/a","/b"))` so env list splitting matches `config._env_overrides` on Windows | `tests/test_config.py::test_env_overrides` passed; full suite green |
| SR-02 | `fc26290` | cwd assertion uses the structured `cwd` field with `os.path.normcase` instead of Git Bash `pwd` stdout | `tests/test_tools.py::test_run_command_cwd_defaults_to_jail` passed; full suite green |
| SR-03 | `65574b2` | All Actions SHA-pinned (checkout v4.4.0, setup-python v5.6.0, upload-artifact v4.6.2, dependency-review v4.9.0, codeql v3.39.7), `persist-credentials: false`, explicit `permissions`; native dependency review runs only when the dependency graph is enabled (visible warning otherwise, never a fake pass); blocking local pip-audit gate over the pyproject runtime closure + URL/VCS dependency rejection | `tests/test_repository.py` workflow policy tests (SHA pinning, credentials, permissions, non-optional gate) passed; local gate recipe executed: `pip-audit -r runtime-requirements.txt` -> "No known vulnerabilities found", exit 0; YAML parsed |
| SR-04 | `51fb143` | `execution.py` backend resolver with fail-closed `auto`, probe-verified `bwrap` (ro-bind root, unshare-all, private tmpfs, allowed-root binds, denied-root shadowing, `--die-with-parent`), `unsafe-direct` behind `execution.allow_unsafe`; `run_command` and new `run_argv` both plan through it and report `backend`/`isolated` | `tests/test_execution.py` 16 passed + 1 skipped (real bwrap, unavailable locally); `run_argv` verbatim-args, denylist, fail-closed and jail tests; protocol e2e includes `run_argv`; full suite green |
| SR-05 | `6b67e60` | Canonical SHA-256 digest of (tool, args) bound into pending records with request/token/session ids; decisions written `O_EXCL`, digest-checked, consumed one-time; revocation unblocks waiters; expired pendings cannot be decided | `tests/test_approvals.py` 11 tests including forged-digest rejection, one-time consumption, revocation, expiry; full suite green |
| SR-06 | `52e3d11` | Per-record `seq`/`prev_hash`/`hash` over canonical JSON; `verify_chain()` across rotation segments; cross-process `flock` on a side lock file; `mcp-anywhere audit --verify` exits 1 on tampering | `tests/test_audit.py` 11 tests: linkage, edited record, deleted record, rotation continuity, legacy migration; CLI verify test; full suite green |
| SR-07 | `6b67e60` | `CallContext.token_id`/`session_id`; session derived from `Mcp-Session-Id` or `X-MCPANYWHERE-Session` with strict validation; stdio per-process identity; identity bound into audit `tool_call` and approval records | `tests/test_middleware.py::test_auth_context_carries_identity_and_session` (valid, invalid and custom session labels); approval identity binding test; full suite green |
| SR-08 | `5bf7939` | Component-wise `O_NOFOLLOW` `dir_fd` walk (O_PATH dirs on Linux) for reads and writes; ENOTDIR/ELOOP during the walk fail closed as `PermissionError` with no fallback to a following open; temp files created inside the validated parent via `dir_fd`; append keeps hard-link refusal and Linux inode verification | `tests/test_security.py`: symlinked intermediate component refused, walk content equality, hard-linked append refused; full suite green |

Supporting change `6423516` (safe first-install defaults, R-01) and the
Phase 0 review artifacts `f5e1e7b` feed every row above; `5bf7939` also
carries Bandit false-positive annotations (`nosec`) for `token_id` labels so
the security gate stays at zero issues.

## 5. Accepted limitations and risks

- The plaintext recovery token copy in `tokens.json` remains necessary for
  URL-only clients. The file is `0600`, but a process running as the same OS
  user can read it. OS credential stores and removal of the recovery copy are
  roadmap work, not implemented guarantees.
- A local same-user process can modify config, write approval decisions, edit
  audit files and signal the server. This release cannot enforce a security
  boundary against that principal.
- stdio has no token and sees all server-enabled tools. It is suitable only
  when the parent process is trusted; it must not be exposed through a
  socket or tunnel.
- `unsafe-direct` and `legacy-shell` are explicitly dangerous compatibility
  backends. They are not sandboxes. `legacy-shell` uses arbitrary shell
  strings and a denylist.
- Bubblewrap isolation is available only when a verified `bwrap` binary is
  installed. Landlock ABI negotiation is not implemented in this release.
- Windows Job Object / restricted token / AppContainer and macOS Seatbelt
  backends are not implemented. Resource limits and process-group cleanup do
  not provide filesystem or network isolation.
- OAuth 2.1 / RFC 9728 / PKCE / resource indicators / audience validation are
  not implemented. Static path tokens are a compatibility mode, not standard
  remote OAuth.
- Quotas and rate limits are in-memory and per-process. Restart or multiple
  workers reset them.
- Audit hash chaining detects local modification but is not a signature,
  remote WORM store, or protection against deletion of the entire chain.
- Tunnel downloads use allowlisted HTTPS, size caps and optional SHA-256
  pins; signature verification and default version pins are not guaranteed.
- Proxy-header trust is disabled by default and must be enabled only behind
  a controlled loopback proxy.
- Third-party AI clients may cache tool descriptions; rug-pull and tool
  shadowing protections require client-side behaviour and are not fully
  enforceable by this server.

## 6. Residual / future work

1. Optional OAuth 2.1 resource-server mode with an external identity
   provider, PKCE, RFC 9728 metadata, RFC 8707 resource indicators and
   audience validation.
2. OS credential-store-backed tokens and removal of plaintext recovery copies.
3. A Landlock backend with ABI feature negotiation, plus Windows and macOS
   native isolation backends with demonstrated enforcement tests.
4. Remote signed audit forwarding, per-tenant quotas and persistent quota
   storage.
5. Cryptographically pinned tool definitions and strict JSON Schema
   `additionalProperties:false` validation for every tool.
6. A conceptual multi-machine registry with per-machine identities, health and
   revocation, without weakening the single-machine baseline.
7. Signed releases, SBOM, provenance attestation, verified default tunnel
   binary pins and reproducible builds.

## 7. Standards and references

- [MCP 2025-11-25 transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [MCP 2025-11-25 authorization](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/basic/authorization.mdx)
- [MCP security best practices](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/tutorials/security/security_best_practices.mdx)
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
- [Linux Landlock](https://www.kernel.org/doc/Documentation/userspace-api/landlock.rst)
- [bubblewrap](https://github.com/containers/bubblewrap)
- [Windows Job Objects](https://learn.microsoft.com/en-gb/windows/win32/procthread/job-objects)
- [Windows restricted tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [Windows AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
- [Python `os.open`](https://docs.python.org/3/library/os.html)
- [GitHub Actions security hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
- [GitHub Dependency Review](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/about-dependency-review)
