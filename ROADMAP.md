# Roadmap

Prioritised by security impact and implementation complexity. Items marked
`Phase 1` are the critical path in this branch. Nothing is marked
production-ready until its tests and CI evidence exist.

## Priority 0 -- critical security (Phase 1, this branch)

| ID | Item | Security impact | Complexity | Status |
| --- | --- | --- | --- | --- |
| R-01 | Safe first-install defaults: read-only tools, shell off, restricted workspace, hidden `/health` | Removes default high-privilege surface | Low | **Done** - `6423516` (tested in test_policy/test_config/test_cli) |
| R-02 | Fix Windows test portability (env separator, `pwd` assertion) | Restores cross-platform CI truthfulness | Low | **Done** - `fc26290` (SR-01/SR-02); Windows + macOS CI green on `11b8f42` |
| R-03 | Fix Dependency Review gate: SHA-pin actions, least-privilege `permissions`, `persist-credentials:false`, local manifest gate, advisory `pip-audit` | Supply-chain CI integrity | Low | **Done** - `65574b2` (SR-03); native gate still needs operator to enable Dependency graph |
| R-04 | Approval integrity: canonical args digest, request/token/session binding, `O_EXCL` one-time decision, expiry, explicit revoke, self-protected approval dir | Prevents approval replay / substitution | Medium | **Done** - `6b67e60` (SR-05, tested) |
| R-05 | Session / identity: session id derivation, token id in `CallContext`, session in audit + approvals | Binds evidence to an operation | Medium | **Done** - `6b67e60` (SR-07, tested); active-session revocation remains future work |
| R-06 | Tamper-evident audit: seq / prev_hash / hash chain, `audit --verify`, rotation | Detects local log tampering | Medium | **Done** - `52e3d11` (SR-06, tested); signing/remote forwarding future |
| R-07 | Filesystem hardening: `O_NOFOLLOW`, `dir_fd` walk, fd re-check, atomic writes, hard-link rejection, protected paths | Resists TOCTOU / link attacks | Medium | **Done** - `5bf7939` (SR-08, tested) |
| R-08 | Execution isolation backend API: `auto`/`bwrap`/`unsafe-direct`/`legacy-shell`, structured `run_argv`, fail-closed `auto`, no silent downgrade | Shell cannot bypass selected isolation | High | **Done** - `51fb143` (SR-04, tested; real-bwrap e2e skips without bwrap) |

## Priority 1 -- protocol, authorisation and diagnostics (Phase 2)

| ID | Item | Security impact | Complexity | Status |
| --- | --- | --- | --- | --- |
| R-09 | MCP protocol/client compatibility: Origin validation already present; verify 2025-11-25 vs SDK 1.30; per-token discovery tests over HTTP/SSE/stdio | Interop + least-privilege discovery | Medium | Partially done in PR #7 |
| R-10 | Centralised capability registry: per-tool/token/client/session/project scopes, read/write/execute separation, expiring grants, execution-time revalidation, revocation during active sessions | Least privilege, blast-radius control | High | Partially done (exact scopes) |
| R-11 | Per-operation quotas and persistent rate limiting | DoS resistance | Medium | In-memory only today |
| R-12 | Doctor diagnostics: scope matrix, backend availability, approval queue health, tunnel health, service health | Operator observability | Low | Partially done |
| R-13 | TokenStore hardening: expiry/revocation/rotation UX, throttling, no log leakage, static bearer/path compatibility preserved | Credential lifecycle | Medium | Partially done |

## Phase 3 -- execution isolation backends (Phase 3)

| ID | Item | Security impact | Complexity | Status |
| --- | --- | --- | --- | --- |
| R-14 | Linux bubblewrap backend: read-only system binds, private PID/IPC/UTS/net namespaces, writable roots, `--die-with-parent`, no-new-privs, process/memory limits | Real OS isolation on Linux | High | Not implemented; `bwrap` absent in sandbox |
| R-15 | Landlock backend (ABI negotiation, no-new-privs, ruleset stack) as an alternative or complement | Kernel-enforced filesystem restriction | High | Not implemented; needs ctypes probe |
| R-16 | Windows backend: Job Object resource limits + restricted token / AppContainer design (may remain design-only with documented non-equivalence) | Honest cross-platform story | High | Not implemented |
| R-17 | macOS backend: document Seatbelt deprecation; no unprivileged CLI sandbox claimed | Honest non-claim | Medium | Documented only |
| R-18 | Real `bwrap` integration test (skipped when unavailable) + CI job with `bwrap` installed | Proves the Linux backend | Medium | Not implemented |

## Phase 4 -- filesystem and tool-registry completeness (Phase 4)

| ID | Item | Security impact | Complexity | Status |
| --- | --- | --- | --- | --- |
| R-19 | Strict JSON Schema (`additionalProperties:false`) for every tool input | Input validation | Medium | Not done |
| R-20 | Tool-definition pinning / hash comparison for rug-pull and shadowing resistance | Client-side trust | Medium | Not done |
| R-21 | Additional tools: process, git, job, service views with the same `@guarded` path | Capability without privilege creep | Medium | Not done |
| R-22 | Multi-machine registry (conceptual): machine id, per-machine tokens, health, revocation | Future scale | High | Design in ARCHITECTURE.md only |

## Phase 5 -- authorisation depth and OAuth (Phase 5)

| ID | Item | Security impact | Complexity | Status |
| --- | --- | --- | --- | --- |
| R-23 | Optional OAuth 2.1 resource-server mode: RFC 9728 PRM, RFC 8414/OIDC discovery, PKCE S256, RFC 8707 resource indicators, audience validation, `WWW-Authenticate` 401 | Standard remote auth | High | Not implemented; static token is not OAuth |
| R-24 | OS credential-store-backed token storage; remove plaintext recovery copy when clients support header tokens | Reduces same-user secret exposure | High | Not implemented |
| R-25 | Expiring / step-up grants with `insufficient_scope` handling | Incremental consent | High | Not implemented |

## Phase 6 -- release and supply-chain hardening (Phase 6)

| ID | Item | Security impact | Complexity | Status |
| --- | --- | --- | --- | --- |
| R-26 | Signed releases, SBOM, provenance attestation | Supply chain | High | Not done |
| R-27 | Reproducible builds and default tunnel binary version pins with signature verification | Supply chain | High | Optional SHA-256 only |
| R-28 | Remote signed audit forwarding / WORM option | Tamper evidence across hosts | High | Not done |
| R-29 | Persistent cross-process quotas | DoS accounting | Medium | Not done |
| R-30 | Release readiness report + migration guide per release | Operational safety | Low | This branch produces the first report |

## Dependency order

```
R-02, R-03 (CI truth)  ─┐
R-01 (defaults)        ─┼─> R-04, R-05, R-06, R-07, R-08 (Phase 1)
                         │
                         ├─> R-09..R-13 (Phase 2)
                         │
                         └─> R-14..R-18 (Phase 3) ─> R-19..R-22 (Phase 4)
                                                    └─> R-23..R-25 (Phase 5)
                                                         └─> R-26..R-30 (Phase 6)
```

## Explicit non-goals

- Multi-tenant hosting, a hosted registry, or a control plane.
- Claiming equivalent isolation on Windows/macOS without demonstrated
  enforcement.
- Replacing an external OAuth authorization server.
- Feature count growth without a security justification.
