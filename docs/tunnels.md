# Tunnels & networking

> **The tunnel does not authenticate.** It makes a token-protected localhost
> server reachable from the internet. Anyone who learns the URL can use it.
> See [security.md](security.md) and [chatgpt.md](chatgpt.md).

## Which one should I use?

| Provider | URL stability | Setup needed | Notes |
| --- | --- | --- | --- |
| **Tailscale Funnel** | permanent `https://<machine>.<tailnet>.ts.net` | Tailscale account, `tailscale up`, Funnel enabled in your tailnet policy | traffic exits via Tailscale's edge |
| **Cloudflare named tunnel** | permanent, your own domain | `cloudflared tunnel login`, `tunnel create`, `tunnel route dns`, credentials in `~/.cloudflared/*.json` | TLS terminates at Cloudflare |
| **ngrok** | permanent with a reserved domain | `NGROK_AUTHTOKEN` or an ngrok config file; `MCP_DOMAIN` for a reserved domain | free tier shows a browser interstitial (API clients are unaffected) |
| **Quick tunnel** | **changes on every restart** | nothing | **opt-in testing only**; never selected by auto-detect |
| **None** | permanent local service, no public URL | nothing | local clients or `mcp-anywhere stdio` |
| **Your own reverse proxy** | your choice | nginx/Caddy with `proxy_pass http://127.0.0.1:8000` | add the hostname to `allowed_hosts` |

`--tunnel auto` (the default) chooses the first usable **stable** provider in
the order Tailscale -> ngrok -> Cloudflare. If none is configured, it installs a
**permanent local-only service** (`none`) instead of handing you an ephemeral
hostname that would break after reboot. It never fabricates a shared public
endpoint. A permanent public URL inherently requires infrastructure you own.

```bash
mcp-anywhere install --tunnel auto      # stable provider, else local-only
mcp-anywhere install --tunnel quick     # explicit, temporary demo URL
```

## Provider details

### Tailscale Funnel (recommended for a permanent URL)

Prerequisites: a Tailscale account, `tailscale up` on this machine, and Funnel
enabled for your tailnet in the Tailscale admin console.

```bash
mcp-anywhere install --tunnel tailscale --yes
```

The supervisor runs:

```
tailscale funnel --bg 8000
```

and reads the machine's DNS name from `tailscale status --json` to publish
`https://<machine>.<tailnet>.ts.net`. No domain needs to be configured; the
`*.ts.net` Host pattern is allowed by default. `mcp-anywhere url` validates
the stored URL before printing it.

### Cloudflare named tunnel

```bash
cloudflared tunnel login
cloudflared tunnel create mcp-anywhere
cloudflared tunnel route dns mcp-anywhere mcp.example.com
mcp-anywhere install --tunnel cloudflare --name mcp-anywhere \
  --domain mcp.example.com --yes
```

The credential file stays in `~/.cloudflared/` - **never** put it inside a
directory the agent's file tools can read. The supervisor runs:

```
cloudflared tunnel --no-autoupdate run mcp-anywhere
```

and uses `--domain` as the public URL / Host allowlist entry. Without a domain
the tunnel starts but no URL is published, because there is nothing safe to
print.

### ngrok

```bash
export NGROK_AUTHTOKEN=...           # never expose this to the agent
export MCP_DOMAIN=my.ngrok-free.app  # reserved domain from the dashboard
mcp-anywhere install --tunnel ngrok --yes
```

User services do **not** inherit the installer shell's environment. Therefore
the installer writes a private `0600` file `<data>/ngrok.yml` containing
`version: "2"` and the authtoken, and the supervisor passes only that file's
**path** to ngrok:

```
ngrok --config <data>/ngrok.yml http 8000 --log stdout --log-format json \
      --url https://my.ngrok-free.app
```

The token is never placed in a process argument (visible in `ps`) and is
scrubbed from `run_command`'s environment. If `NGROK_AUTHTOKEN` is absent,
ngrok's own config file is used and no `--config` flag is added. Auto-detect
recognises `NGROK_AUTHTOKEN`, `<data>/ngrok.yml`, and the platform's default
ngrok config locations.

### Quick tunnel (ephemeral, testing only)

```bash
mcp-anywhere install --tunnel quick --yes
# -> https://random-words.trycloudflare.com
```

The supervisor reads the public hostname from `cloudflared`'s stderr, validates
it, adds it to the Host allowlist, writes `state.json` and prints the URL. On
restart the hostname changes - update your connector or choose a stable
provider. Auto-detect never chooses `quick`.

### None (local only)

```bash
mcp-anywhere install --tunnel none --yes
mcp-anywhere url          # http://127.0.0.1:8000/t/<token>/mcp
```

Nothing is downloaded and no port is exposed beyond loopback.

## How the supervisor works

```
tunnel.py: managed process (in the same process as the MCP server)
  +- wait for the local port (up to 30 s)
  +- spawn provider command (stdout/stderr -> logs/tunnel.log)
  +- parse public URL (trycloudflare stderr regex / ngrok JSON log regex)
  +- validate_public_url()  - HTTPS, no userinfo/path/query, DNS-safe host
  +- config.allowed_hosts += hostname (live, in-memory)
  +- state.json = {"url": ..., "pid": ..., "port": ..., "provider": ...}
  +- watch loop: restart with 5->10->20->40->60 s backoff, re-discover the URL
```

On shutdown the whole process group is terminated so no orphan tunnel is left
behind. `quick` is the only provider whose hostname is expected to change; the
new URL is written to `state.json` and must be pasted into your client again.

## Reverse proxy / own domain

```nginx
server {
    listen 443 ssl http2;
    server_name mcp.example.com;
    # consider an extra layer: auth_request, mTLS, or an IP allowlist
    location / {
        proxy_pass       http://127.0.0.1:8000;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;            # SSE needs buffering off
        proxy_buffering off;
    }
}
```

```bash
mcp-anywhere access host mcp.example.com
mcp-anywhere config set allowed_origins https://app.example.com
mcp-anywhere config set rate_limit_trust_proxy_headers true   # loopback peer only
mcp-anywhere restart
```

Notes:

- `Origin` and `Sec-Fetch-Site` checks still apply. `allowed_origins` is
  validated as a bare `http(s)://host[:port]` origin. For several origins use
  a JSON array:
  `mcp-anywhere config set allowed_origins '["https://app.example.com","https://admin.example.com"]'`.
- `rate_limit_trust_proxy_headers` only has an effect when the TCP peer is
  loopback, so a remote client cannot forge a fresh bucket with XFF.
- The server binds to `127.0.0.1` by default; keep it that way.
- `access host` takes a pattern directly (`add` is not a subcommand).

## Binary downloads

Tunnel binaries are fetched lazily, only when needed and not already on `PATH`
or in `<data>/bin`. Protections:

- HTTPS only, host allowlist: `github.com`, `objects.githubusercontent.com`,
  `release-assets.githubusercontent.com`, `bin.equinox.io`,
  `bin.equinox.io.cdn.cloudflare.net`, `releases.cloudflare.com`,
  `pkgs.tailscale.com`;
- 180 s timeout, 300 MiB total cap, archive-member cap, minimum-size check;
- optional SHA-256 pinning via `MCP_CLOUDFLARED_SHA256` / `MCP_NGROK_SHA256`;
- download into a private `0700` staging directory under `<data>/bin`, extract
  **one regular file by basename** (no archive paths, `..`, symlinks or device
  nodes), `0755` on POSIX, then `os.replace()` into place; staging files and
  archives are always removed.

**Residual risk:** without a pinned SHA-256 you trust the vendor's current
release. There is no signature verification. Managed deployments should pin
checksums, or pre-place the binary on `PATH`.

## Host / Origin allowlist

`default_allowed_hosts()` returns loopback patterns plus provider patterns and
the configured domain. `HostGuardMiddleware` accepts exact hosts, `host:*`
(port wildcard), `*.example.com` subdomains, and bracketed IPv6 literals such
as `[::1]:*`. The live tunnel hostname is added at runtime. DNS-rebinding and
cross-site browser requests are rejected with `421` / `403`.

The MCP SDK's own `TransportSecuritySettings` is disabled because it supports
neither wildcard hostnames nor IPv6 literals, and would return `421` behind
normal tunnels. `HostGuardMiddleware` is a strict superset for our purposes.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `421 Misdirected Request` | Host not in allowlist: `access host <hostname>`, `restart` |
| `403` with `Origin` | browser/client sent a cross-site origin; add it to `allowed_origins` or use a desktop client |
| no public URL | auto-detect found no stable provider and installed local-only; configure Tailscale/ngrok/Cloudflare, or use `--tunnel quick` for a test |
| URL changed after reboot | `quick` tunnel; switch to Tailscale/ngrok/Cloudflare |
| `ngrok` "authentication failed" | `NGROK_AUTHTOKEN` was not present when the installer ran, or is invalid; re-run the installer with it set so `<data>/ngrok.yml` is written |
| ChatGPT sees an HTML interstitial | free ngrok browser interstitial; use a reserved domain or another provider |
| no URL after 180 s | `mcp-anywhere logs`, `doctor`, firewall, tunnel credentials |
| tunnel binary download failed | proxy blocks GitHub; place the binary on `PATH` manually |
