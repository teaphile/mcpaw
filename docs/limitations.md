# Limitations - what MCPANYWHERE cannot do

This file is part of the security model. If a guarantee is not listed here or
in [security.md](security.md), it is not offered.

## 1. It is not a sandbox (unless the bubblewrap backend is active)

- Execution runs under the configured `execution.backend`:
  - `auto` / `bwrap` (Linux with bubblewrap installed): the child runs in
    fresh user/mount/PID/IPC/UTS/net namespaces with `/` read-only, allowed
    roots bound read-write and denied roots shadowed. This IS an OS sandbox,
    subject to bubblewrap and kernel behaviour - it is not a container
    runtime and does not limit CPU/memory (only wall-clock timeout and
    process-group kill).
  - `unsafe-direct` (requires `execution.allow_unsafe=true`): runs as **your
    OS user with NO isolation**. It can read any file the user can read, use
    the network, install software and reach other machines.
  - When `auto` cannot provide bubblewrap it **fails closed** - it never
    silently runs unisolated.
- `run_command` is an arbitrary shell string (legacy). Inside `bwrap` it is
  wrapped with `sh -c`; under `unsafe-direct` it is a plain shell. Prefer
  `run_argv`.
- `allowed_roots` / `denied_roots` always constrain the **file tools**. They
  constrain execution only through the bubblewrap backend (binds/shadows);
  they do not constrain `unsafe-direct`.
- `command_policy.mode=denylist` (the default) is a best-effort list of ~26
  catastrophic patterns. Quote removal and normalisation catch trivial
  obfuscation, but `python -c '...'`, encoded payloads, or any other construct
  bypass it. `allowlist` is the only real command restriction.
- `access shell off` is the only built-in way to remove execution entirely.
  On Windows and macOS no OS isolation backend exists in this release:
  `auto` fails closed and only the explicit `unsafe-direct` opt-in runs
  commands at all. For strong isolation on those platforms use a container/VM
  or a dedicated, unprivileged OS user.

## 2. The URL is a bearer credential

- Anyone who possesses it can exercise every capability enabled by the current
  policy, from anywhere, until it is rotated or expires.
- It appears in browser history, screenshots, chat messages, proxy logs, shell
  history and client configuration. `Referrer-Policy: no-referrer` and
  `Cache-Control: no-store` reduce one class of leaks, not all of them.
- There is no mTLS, client certificate, device binding, IP allowlist,
  per-session cryptographic identity, or second factor.
- `tokens.json` stores SHA-256 digests **and a plaintext recovery copy** of each
  token so the CLI can print the URL. It is `0600` in a `0700` directory, but
  any process running as the same user can read it.
- `token --rotate` revokes all previous tokens immediately - there is no grace
  period, and it cannot undo actions already taken.

## 3. Scopes, approvals and quotas are not privilege boundaries

- `tools/list` is filtered per token, but this is discovery only: every
  call is still authorised independently. stdio has no token and sees every
  server-enabled tool.
- OAuth 2.1 authorisation-server discovery, protected-resource metadata and
  incremental `WWW-Authenticate` scope challenges are not implemented. Tokens
  are static, operator-managed bearer/path credentials.
- There are no per-tool quotas, only one hourly total (`quota.max_calls_per_hour`).
- Quotas and rate-limit buckets are in-memory, per-process, and reset on
  restart. Multiple server processes do not share them.
- Approvals are files in `<data>/approvals/`. A local process as the same user
  can write a decision file. Approvals control remote callers, not the machine's
  owner.
- `rate_limit_trust_proxy_headers` trusts the header your loopback proxy sets;
  only enable it behind a proxy you control.

## 4. Filesystem residual risks

- `resolve_path()` resolves symlinks before the jail check and IO uses
  `O_NOFOLLOW` / fd re-validation / atomic replace, but a **TOCTOU race**
  remains if another local process swaps paths concurrently.
- The application's own config, tokens, state, quota and approvals files are
  always protected from the file tools. Other sensitive files are protected only
  by `denied_roots` (default: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`,
  `~/.docker`) and `allowed_roots`.
- A hard link to a protected file is handled for writes, but file-tool reads
  are still possible if a path inside the jail points at content you did not
  intend to expose. Review your roots.
- `allowed_origins` entries are validated and used only for `Origin` checking;
  no permissive CORS headers are emitted. Cross-site browser apps cannot use
  this server as a general API.

## 5. Network / tunnel residual risks

- A tunnel provider terminates TLS and sees URLs and payloads. There is no
  end-to-end encryption past that point. Choose a provider you trust.
- A **permanent public URL requires infrastructure you own** (Tailscale,
  ngrok reserved domain, Cloudflare named tunnel, or your own reverse proxy).
  Auto-detect never creates an account and never invents a shared hostname. With
  no stable provider it installs a permanent **local-only** service.
- `quick` tunnels are opt-in and ephemeral; the hostname changes on restart.
- The SDK's `TransportSecuritySettings` is disabled in favour of our own Host /
  Origin guard. That guard supports wildcards and live host updates, but it is
  custom code - review [middleware.py](../src/mcp_anywhere/middleware.py).
- `validate_public_url()` accepts plain DNS hostnames and loopback IPv4. It does
  not accept IPv6 literals as public tunnel URLs, though bracketed IPv6 Host
  patterns are supported in `allowed_hosts`.
- `/health` requires a token by default and returns only
  `{"status":"ok"}`. Setting `health_public=true` exposes that one route
  without authentication; hiding the port behind a tunnel provider is not
  authentication.

## 6. Supply chain

- `mcp` and `uvicorn` have version ranges, not a committed lockfile or SBOM.
  `pip-audit` and Dependabot are advisory; they do not guarantee a clean tree.
- Installer source tarballs and `uv` archives are verified **only** when you
  supply `MCP_ANYWHERE_SHA256` / `MCP_UV_SHA256`. Piping a remote script into a
  shell always trusts that script at that moment.
- Tunnel binaries use allowlisted HTTPS hosts, size caps, private staging and
  optional SHA-256 pinning. There is **no signature verification** and no
  default version pin. Set `MCP_CLOUDFLARED_SHA256` / `MCP_NGROK_SHA256` in
  managed environments, or pre-install the binary on `PATH`.
- ngrok authtokens are stored in a private `0600` `<data>/ngrok.yml` so a
  headless service can start unattended. The file is readable by the same OS
  user.

## 7. Persistence & platform

- Linux uses a **user** systemd service; boot-time start depends on
  `loginctl enable-linger` succeeding. The fallback is a `@reboot` cron line
  that starts ~20 s after boot.
- macOS LaunchAgents and Windows Scheduled Tasks start at **logon**, not before
  any user logs in. A machine that is asleep or off cannot answer connectors.
- A PID from `state.json` is checked against `/proc/<pid>/cmdline` (Linux) or
  `ps` (macOS) before signalling; on Windows the service manager is used. This
  reduces, but does not eliminate, PID-reuse risk.
- Only one server process is supported per config directory. No clustering,
  leader election or shared state.
- `mcp-anywhere stdio` has no HTTP middleware, no token and no audit output by
  default. Its security is the local process boundary and the same file/command
  policy.

## 8. Observability & compliance

- The audit log is JSONL with redaction and rotation, but it is **not**
  cryptographically signed, append-only, or tamper-evident against the local
  user. Forward it off-host if you need that.
- Redaction is pattern-based. A novel secret format in tool arguments or
  command output may not be masked.
- There is no SIEM integration, alerting, usage dashboard, per-user
  attribution beyond token ids, or data-loss-prevention engine.
- No telemetry is collected, so the maintainers cannot warn you about a
  compromised deployment.

## 9. Explicitly unsupported

- Running as root / SYSTEM, or multi-tenant hosting for people who do not trust
  each other.
- Protecting a machine whose OS account is already compromised.
- Guaranteeing that an AI agent will obey `INSTRUCTIONS`, tool descriptions or
  prompt-injection guidance. Policy enforcement is server-side; model behaviour
  is not.
- Replacing a container, VM, firewall, EDR, secrets manager or backup system.

If you need any of those, put MCPANYWHERE inside an appropriately isolated
environment and treat its policy as one layer, not the boundary.
