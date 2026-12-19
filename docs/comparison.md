# Comparison with related MCP systems

**Reviewed:** 2026-12-15, using the GitHub API for repository metadata and the
official specification files in `modelcontextprotocol/modelcontextprotocol`.
This is a design review, not a benchmark, a security certification, or an
endorsement. The projects below solve adjacent problems; none is a drop-in
replacement for a self-hosted machine bridge.

## 1. What was compared

| Project / document | What it is | What it optimises for |
| --- | --- | --- |
| [MCP specification 2025-11-25: transports](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/basic/transports.mdx) | Normative Streamable HTTP / SSE rules | Origin validation, loopback binding, authentication, session safety |
| [MCP specification 2025-11-25: authorization](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/basic/authorization.mdx) | Optional OAuth 2.1 profile for HTTP transports | Protected-resource metadata, discovery, scoped access tokens |
| [MCP security best practices 2025-11-25](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/docs/2025-11-25/tutorials/security/security_best_practices.mdx) | Implementation guidance | Scope minimisation, local-server compromise, SSRF, session hijacking, consent |
| [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk) | Official Python SDK (25k+ stars at review time) | FastMCP, stdio / Streamable HTTP / SSE, transport security settings |
| [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) | Official reference servers (92k+ stars) | Small educational examples, explicitly labelled "not production-ready" |
| [coleam00/remote-mcp-server-with-auth](https://github.com/coleam00/remote-mcp-server-with-auth) | Remote MCP template on Cloudflare Workers with GitHub OAuth | Hosted deployment, `/mcp` + `/sse`, centralised tool registration, role-based writes |
| [punkpeye/awesome-remote-mcp-servers](https://github.com/punkpeye/awesome-remote-mcp-servers) | Curated list of hosted remote MCP endpoints | URL-based distribution, usually OAuth or API keys, no local runtime |

## 2. Requirements taken from the specification

The 2025-11-25 transport specification says a Streamable HTTP server **MUST**
validate `Origin`, **SHOULD** bind only to localhost when running locally, and
**SHOULD** authenticate all connections. Its security guidance warns against
wildcard or omnibus scopes, recommends a minimal initial scope set, and asks
local MCP servers to restrict HTTP access or use stdio. The authorization
specification is optional for MCP implementations, but when used it requires
OAuth 2.1 protected-resource metadata and discovery.

MCPANYWHERE 1.0.0 aligns as follows:

| Guidance | Implementation here | Remaining difference |
| --- | --- | --- |
| Validate `Origin`, bind loopback, authenticate | `HostGuardMiddleware`, `AuthMiddleware`, default `host=127.0.0.1`, token path / Bearer | The SDK's exact-host DNS-rebinding guard is disabled in favour of a stricter custom wildcard-capable guard; see `middleware.py` |
| Least privilege, no omnibus scopes | `capabilities.py` defines exact tool scopes; new primary tokens get only enabled tool names; secondary tokens default to `read` | Group scopes and `*` remain available for explicit operator overrides; `doctor` warns on them |
| Scope-aware discovery | `server.py` filters `tools/list` per token for both HTTP transports | stdio has no token and therefore sees all server-enabled tools |
| Pre-configuration consent for one-click local servers | Auto install prints a preflight access review; guided setup prints a full summary and requires `YES` before writes | A non-interactive `--yes` path intentionally bypasses prompts for automation |
| Sandbox / minimal privileges | Profiles, file jail, denied credential roots, approvals, quotas, command allowlists | **No OS sandbox.** `run_command` is a shell as the user. Disable it for real confinement |
| OAuth 2.1 for HTTP auth | Operator-managed static 256-bit bearer/path tokens, rotation, expiry, revocation | **Not implemented:** no `/.well-known/oauth-protected-resource`, no `WWW-Authenticate` scope challenges, no per-session identity |
| Local HTTP restriction | Token required for every route by default; `/health` hidden by default | A local process as the same user can still read the token registry |

## 3. Design ideas adopted from adjacent projects

- **Official Python SDK:** use `FastMCP` for all three transports, but register
  only policy-enabled tools and wrap discovery for exact scopes. The SDK's
  `TransportSecuritySettings` cannot express wildcard tunnel hostnames, so the
  project uses its own host guard instead of weakening the allowlist.
- **Official reference servers:** keep the tool surface small and auditable,
  but add the production controls that the reference repository explicitly
  says it does not provide: authentication, audit logging, rate/body limits,
  service management, configuration validation and a documented threat model.
- **Remote OAuth template:** centralised tool metadata, explicit tool
  registration, MCP tool annotations, and both `/mcp` and legacy `/sse`.
  Unlike that template, MCPANYWHERE does not require a Cloudflare account,
  a database, GitHub OAuth, or a hosted Worker; all state stays on the
  operator's machine.
- **Hosted remote-server lists:** a URL is the distribution unit. Here the
  URL contains a high-entropy token because common URL-only clients cannot
  send a static header. That trade-off is stated in the README, security
  docs and CLI output.

## 4. Where this project goes further

1. **Two installation modes with one output owner.** Bootstrap scripts print
   compact `[BOOTSTRAP]` steps; the Python CLI prints one framed wordmark and
   a sectioned report. No duplicate banner, no emoji, no decorative symbols.
2. **Manual access control at runtime.** Every capability can be granted,
   revoked, approved, rate-limited or jailed without reinstalling. The guided
   wizard explains what each option installs and exposes.
3. **Exact, synchronisable token scopes.** `token --sync-scopes`, automatic
   primary-scope synchronisation after `access` changes, and `doctor` checks
   for wildcard or stale scopes.
4. **Honest limitations.** OAuth 2.1 discovery, OS sandboxing, same-user
   local processes, per-process quotas, plaintext recovery tokens and unsigned
   tunnel binaries are documented rather than hidden.
5. **Repository policy as code.** `scripts/check_text.py` enforces ASCII
   output, the first-release version line, and a single wordmark owner in CI.

## 5. Deliberate non-goals

MCPANYWHERE is not an MCP registry, a multi-tenant SaaS, a replacement for
an OAuth authorisation server, a container runtime, or a general-purpose
secrets manager. It is a single-user, self-hosted bridge from an MCP client
to one machine. If you need multi-user identity, centrally revoked sessions,
or hardware-isolated execution, put this server behind an identity-aware
proxy and an OS/container sandbox, or use a hosted remote MCP provider.

See [limitations.md](limitations.md), [security.md](security.md) and
[architecture.md](architecture.md) for the full trust model.
