# Security Policy

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private vulnerability reporting:
**https://github.com/teaphile/mcpaw/security/advisories/new**

Include: affected version, OS, a minimal reproduction, impact, and (if you
have one) a suggested fix. You should receive an acknowledgement within
**72 hours** and a status update within **7 days**. We will coordinate
disclosure with you and credit you in the advisory unless you prefer
anonymity.

If private reporting is unavailable, open a normal issue containing only
"I would like to report a security issue" and no technical detail, and a
maintainer will provide a private channel.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | [YES] (1.0.0 is the first public release) |
| unpublished prototype | [NO] (reinstall from 1.0.0) |

Future changes will be gradual `1.x` releases; there is no 2.x line yet.

## Scope

In scope: authentication bypass, path-jail escape **through the file tools**,
command-policy bypass that reaches code execution when `allow_shell` is
`false`, token disclosure, log forging, service-file injection, unsafe
download handling, and any way a remote client can exceed the configured
access policy.

Out of scope / by design:

- `run_command` is a **shell running as your user**. It is not a sandbox and
  is explicitly not confined by `allowed_roots`. Reporting "a shell command
  can read /etc/passwd" is not a vulnerability; it is documented in
  [docs/security.md](docs/security.md) and [docs/limitations.md](docs/limitations.md).
  Set `allow_shell: false` for real confinement.
- Anyone who possesses the MCP URL has full access granted by the current
  policy. That is what the token is for. Protect it like a password.
- A compromised or malicious MCP client, prompt injection in content the
  agent reads, and your tunnel provider (TLS terminates there).
- A local process running as the same user. This is not a privilege boundary;
  it can read the `0600` token registry (which includes a plaintext recovery
  copy), edit config, or write an approval decision.
- OAuth 2.1 authorization-server discovery and `WWW-Authenticate` scope
  challenges are not implemented. This server uses operator-managed static
  bearer/path tokens. See [docs/comparison.md](docs/comparison.md).

## Hardening checklist for operators

1. `mcp-anywhere access shell off` on any machine that matters - this is the
   single biggest reduction in risk.
2. `mcp-anywhere access root add <specific-dir>`; keep `denied_roots` covering
   `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`.
3. `mcp-anywhere access approvals sensitive` if a human is usually present.
4. `mcp-anywhere access policy allowlist` plus `access allow-command ...` for
   an auditable command set.
5. Prefer `tailscale` (a machine can be disabled from the control plane) or
   your own Cloudflare named tunnel for a stable URL. `quick` is opt-in,
   ephemeral, and never chosen by auto-detect.
6. Use scoped, short-lived tokens for secondary clients:
   `mcp-anywhere token --create name --scope read --ttl 3600`.
7. `mcp-anywhere doctor --strict` after every change; review
   `mcp-anywhere logs` and `logs/audit.log`.
8. Rotate after any doubt: `mcp-anywhere token --rotate`, update the
   connector, `mcp-anywhere restart`.
9. Run under a dedicated OS user if the machine holds anything valuable.
10. Keep Python, `mcp`, `uvicorn` and the tunnel client patched. Pin download
    checksums (`MCP_CLOUDFLARED_SHA256` / `MCP_NGROK_SHA256`) in managed
    environments.

## Incident response

See [docs/operations.md](docs/operations.md#incident-response). In short:
`mcp-anywhere down` -> rotate -> review the audit log -> rebuild if you suspect
host compromise. Rotating a token does **not** undo actions already taken.
