# Compatibility

Date: 2026-12-15. Branch: `arena/072a8303-mcpaw`. Baseline: `origin/main`
`6f3cc0f` (2.0.0); PR #7 head `a25e7e3` (1.0.0). This document records what
MCPANYWHERE claims to interoperate with, what was verified, and what is not
guaranteed.

## 1. MCP specification versions

| Spec version | Support level | Evidence / notes |
| --- | --- | --- |
| 2025-03-26 | Not targeted | Superseded; no compatibility testing |
| 2025-06-18 | Not targeted | Superseded |
| 2025-11-25 | Primary target | Streamable HTTP `/mcp`, legacy SSE `/sse`, Origin validation, loopback binding, `MCP-Session-Id`, `MCP-Protocol-Version` negotiation |
| 2026-07-28 | Not claimed | Changes Streamable HTTP to a single POST endpoint, drops `Mcp-Session-Id` on the modern lifecycle and requires `MCP-Protocol-Version` to match body `_meta`. Not implemented; older clients still speak 2025-11-25. SDK pinned at `mcp>=1.30,<2` implements 2025-11-25 behavior |
| draft | Not targeted | Moving target |

If a client negotiates only 2026-07-28 semantics, it is not supported by this
release. `server.initialize` still reports the negotiated protocol version
returned by FastMCP so clients can detect a mismatch.

## 2. SDK and runtime

| Component | Constraint | Verified |
| --- | --- | --- |
| Python | `>=3.10` (classifier list 3.10-3.13) | Local 3.11.2; CI matrix 3.10-3.13 on Ubuntu/Windows/macOS |
| MCP Python SDK | `mcp>=1.30,<2` | Installed in `.venv`; stdio and HTTP/SSE protocol tests |
| FastMCP (via SDK) | Bound through `mcp.server.fastmcp` | Real `uvicorn` + MCP client session tests |
| uvicorn | `>=0.27` | HTTP/SSE tests |
| External deps of the package | none beyond the above | `pyproject.toml` has no runtime deps besides `mcp`, `uvicorn` |

No new runtime dependency is introduced by this engineering pass beyond the
standard library.

## 3. Transports

| Transport | Endpoint | Auth | Verified |
| --- | --- | --- | --- |
| Streamable HTTP | `POST /mcp` (+ GET/DELETE session handling by SDK) | URL-path token or `Authorization: Bearer` | Protocol tests over real uvicorn |
| Legacy SSE | `GET /sse` + `POST /message` | Same | Protocol tests |
| stdio | `mcp-anywhere serve --stdio` | None (inherits parent process trust) | Smoke test + protocol test |

Notes:

- HTTP/SSE paths require a token; a bad token returns 404 (no oracle).
- stdio sees all server-enabled tools and must never be exposed through a
  socket or tunnel.
- `/health` is hidden by default; `health_public=true` opts in.

## 4. Clients

| Client | Status | Notes |
| --- | --- | --- |
| Official MCP Python SDK `ClientSession` | Verified in tests | Primary test client |
| ChatGPT / Claude / Cursor remote MCP | Expected to work over Streamable HTTP with a URL token or Bearer header | Not automated in CI; OAuth discovery is not implemented, so clients requiring OAuth 2.1 will fail closed |
| Any client that caches tool lists | Works, but rug-pull resistance is limited | Tool-definition pinning is roadmap R-20 |

## 5. Platforms

| Platform | Install | Service | Filesystem jail | Execution isolation | Verified |
| --- | --- | --- | --- | --- | --- |
| Linux | `install.sh` / pip / uv | systemd user (linger) or cron | `O_NOFOLLOW` + fd re-check | `bwrap` backend when installed; otherwise fail-closed `auto` | Tests on Ubuntu CI; local Linux 6.1.158+ |
| macOS | `install.sh` / pip / uv | LaunchAgent | `O_NOFOLLOW` where available | No unprivileged CLI backend claimed | macOS CI jobs |
| Windows | `install.ps1` / pip / uv | Scheduled Task | device/UNC rejection + path checks | No Job Object/AppContainer backend claimed | Windows CI jobs (portability fixed in this branch) |

Cross-platform isolation is not equivalent. `auto` selects `bwrap` only on
Linux when the binary is present; on Windows/macOS `auto` fails closed unless
the operator explicitly chooses `unsafe-direct` or `legacy-shell`.

## 6. Install and upgrade

| Path | Behaviour | Notes |
| --- | --- | --- |
| Fresh install (1.x / this branch) | Read-only tools, shell disabled, restricted workspace, hidden health, exact primary scopes, secondary `read` default | Safe defaults |
| Upgrade from v2 snapshot (`ddc2608`) | Config validated and migrated; explicitly enabled shell/writes preserved, never silently enabled | Unit marker cleanup for unpublished units |
| Upgrade from `main` 2.0.0 | Same migration path; version reported as 1.0.0 per PR #7 release decision | Documented in CHANGELOG |
| Corrupt config | Quarantined; server refuses to start rather than falling back to permissive defaults | `config.load_config` |

## 7. Breaking changes versus `main` 2.0.0

1. Version string changes from 2.0.0 to 1.0.0 (PR #7 release decision).
2. Primary token scopes are exact tool names, not wildcards.
3. Secondary tokens default to `read`.
4. `/health` is private by default.
5. `run_command` shell is disabled by default; `run_argv` is preferred.
6. Legacy `mcp_anywhere.sh` / `.ps1` installers print `[BOOTSTRAP]` only.
7. Audit records gain a hash chain (`seq`, `prev_hash`, `hash`).
8. Approval records gain digest / session binding and one-time consumption.

## 8. Not guaranteed

- OAuth 2.1 / RFC 9728 / PKCE interop.
- 2026-07-28 transport semantics.
- Equivalent OS isolation on Windows and macOS.
- Multi-machine registry behaviour (design only).
- Persistent quotas across restarts or multiple worker processes.
- Audit immutability against same-user deletion.
- Real bubblewrap execution on machines without `bwrap`.
- PowerShell syntax cannot be parsed in a Linux-only sandbox; it is validated
  by the Windows CI job.
