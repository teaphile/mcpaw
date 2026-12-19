# Connecting ChatGPT

ChatGPT custom connectors can supply a URL but **cannot send a static
`Authorization` header**. MCPANYWHERE therefore supports a 256-bit token in the
URL path. That URL is a password: anyone who has it can use every capability
your current policy grants.

## 1. Prepare a safe starting policy

```bash
mcp-anywhere access show
# Recommended for a first connection:
mcp-anywhere access profile readonly
mcp-anywhere access root add ~/mcp-anywhere-workspace
mcp-anywhere restart
```

You can widen access later with `access grant`, `access shell on`, etc. Default
auto-install uses the `balanced` profile with a dedicated workspace jail for
file tools and the shell enabled - read [security.md](security.md) first.

## 2. Get the URL

```bash
mcp-anywhere url
```

It looks like:

```
https://your-box.tail1234.ts.net/t/Rk3n8xQ2.../mcp
```

or, for a local-only install, `http://127.0.0.1:8000/t/<token>/mcp` (not
reachable from ChatGPT's servers). A public URL needs a stable tunnel provider
you own; see [tunnels.md](tunnels.md).

## 3. Add the connector

ChatGPT web -> **Settings -> Connectors -> Advanced -> Add custom connector**

| Field | Value |
| --- | --- |
| Name | anything, e.g. `my-laptop` |
| MCP Server URL | the URL from step 2 |
| Authentication | **None** (the token is in the path) |

Save. After a moment the connector shows the tools enabled by your policy
(10 by default; 13 at most). In a GPT, the same URL goes under
**Configure -> Actions -> MCP**.

## 4. First prompts

Start inside the workspace and avoid destructive actions:

> List the files in `~/mcp-anywhere-workspace`.

> Create `hello.py` in the workspace that prints the current git branch, then
> read it back.

Only then consider enabling writes/shell for real work. Avoid pasting the URL
into chats, screenshots, issue trackers or CI logs.

## If the connector cannot connect

1. `mcp-anywhere doctor` - checks the tunnel, port, token and service.
2. `mcp-anywhere status` - is the service up, and what URL is stored?
3. `curl -i <base>/health` - should return `{"status":"ok"}`. `/health` is the
   only optionally public route and discloses nothing else.
4. `curl -i <mcp-url>` - a plain GET returns `406` (or another 4xx) because it
   lacks MCP headers; `404` means the token in the URL is wrong.
5. `mcp-anywhere logs -n 100` - look for `auth` failures and `invalid_host`.

| Cause | Fix |
| --- | --- |
| No public URL | auto-detect installed a permanent local-only service; configure Tailscale / ngrok / Cloudflare and reinstall |
| Quick tunnel restarted | `mcp-anywhere url`, paste the new URL - or switch to a stable provider |
| Token rotated | `mcp-anywhere url`, paste the new URL in every connector |
| Machine asleep or offline | connectors cannot wake it; use a machine that stays on |
| Tailscale Funnel off | enable Funnel in the Tailscale admin console, `tailscale up`, then reinstall with `--tunnel tailscale` |
| `421 Misdirected Request` | `mcp-anywhere access host <hostname>`, `restart` |
| Approvals enabled | a call may time out waiting for `mcp-anywhere approve <id>`; use `approvals off` for unattended use |
| `health_public false` (default) | ChatGPT may not need `/health`; an unauthenticated curl check gets `404`. Use the token-prefixed health URL or `mcp-anywhere doctor` |

## Notes specific to ChatGPT

- The token lives in the path because URL-only clients cannot send a static
  header. `Referrer-Policy: no-referrer` and `Cache-Control: no-store` reduce
  browser leakage, but proxy logs, screenshots and chat history remain risks.
- ChatGPT prefers **Streamable HTTP** (`/mcp`). `/sse` exists for older local
  clients; use it only if your client requires SSE.
- Tool calls run server-side with a timeout of roughly 30-60 seconds. For long
  jobs, start them with output redirected to a file inside the workspace and
  poll with `run_command` / `read_file`.
- A human-approval mode (`sensitive` / `all`) is usually incompatible with
  unattended ChatGPT automation.
- Rotate immediately if the URL was shared: `mcp-anywhere token --rotate`,
  update the connector, `mcp-anywhere restart`. Rotation invalidates all old
  tokens and does not undo actions already taken.

See [clients.md](clients.md) for Claude, Cursor, stdio and Bearer examples.
