# Connecting MCP clients

Three transports are available:

| Transport | URL / command | Auth | Best for |
| --- | --- | --- | --- |
| Streamable HTTP | `<base>/t/<token>/mcp` | token in the path | ChatGPT custom connectors, remote clients |
| Streamable HTTP + Bearer | `<base>/mcp` | `Authorization: Bearer <token>` | local scripts, SDKs, anything that can send a header |
| SSE | `<base>/t/<token>/sse` | token in the path | older clients that require SSE |
| stdio | `mcp-anywhere stdio` | none - no network | Claude Desktop, Cursor, local tools |

Get the current URLs any time:

```bash
mcp-anywhere url          # Streamable HTTP URL with the path token
mcp-anywhere status       # service, masked token, URL, full access summary
mcp-anywhere token --show # full primary token (handle with care)
```

> The printed URL contains a 256-bit secret. Redact `/t/<token>/` as
> `/t/<redacted>/` before sharing screenshots, logs or bug reports.

## ChatGPT

1. Run `mcp-anywhere url`.
2. ChatGPT -> **Settings -> Connectors -> Add custom connector**.
3. Name: anything. **MCP Server URL**: the URL from step 1.
   **Authentication**: **None** - the token is already in the path.
4. Save. `tools/list` returns only the tools enabled by the server policy
   (10 by default, 13 at most).

See [chatgpt.md](chatgpt.md) for a step-by-step walkthrough and troubleshooting.

## Claude Desktop / Cursor (stdio, recommended locally)

No port, token, tunnel or browser involved. Find the CLI inside the private
venv:

```bash
# Linux / macOS
~/.local/share/mcp-anywhere/venv/bin/mcp-anywhere
# Windows
%LOCALAPPDATA%\mcp-anywhere\venv\Scripts\mcp-anywhere.exe
```

`claude_desktop_config.json` (macOS:
`~/Library/Application Support/Claude/claude_desktop_config.json`; Windows:
`%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "mcp-anywhere": {
      "command": "/absolute/path/to/venv/bin/mcp-anywhere",
      "args": ["stdio"]
    }
  }
}
```

Cursor and other desktop clients use the same `command` + `args` shape in
their MCP configuration. Use an absolute path; GUI apps do not inherit your
shell's `PATH`. stdio uses the same config, policy, jail and tools as the HTTP
server, but audit output is suppressed so stdout stays a clean MCP channel.

## Remote clients that accept a URL

Use the SSE URL from `mcp-anywhere status` for clients that only support SSE,
or the Streamable HTTP URL for modern clients. If your client can set headers,
prefer Bearer so the secret never appears in a URL:

```bash
BASE=http://127.0.0.1:8000
TOKEN="$(mcp-anywhere token --show)"
# Use BASE/mcp with: Authorization: Bearer TOKEN
```

Python example with the official MCP client (also used by this project's
end-to-end tests):

```python
import asyncio
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

URL = "http://127.0.0.1:8000/mcp"
TOKEN = "...your token..."

async def main():
    async with streamablehttp_client(
        URL, headers={"Authorization": f"Bearer {TOKEN}"}, timeout=10
    ) as (read, write, _), ClientSession(read, write) as session:
        info = await session.initialize()
        print(info.serverInfo.name, info.instructions)
        tools = await session.list_tools()
        print([tool.name for tool in tools.tools])
        result = await session.call_tool("server_info", {})
        print(result.content[0].text)

asyncio.run(main())
```

For path-token clients, use `f"{BASE}/t/{TOKEN}/mcp"` with no headers. For SSE,
use `sse_client(f"{BASE}/t/{TOKEN}/sse")`. A plain `GET /mcp` without the
`Accept` headers an MCP client sends returns `406`; that is expected.

## Secondary / scoped tokens

```bash
mcp-anywhere token --create phone --scope read --ttl 3600
# prints the token ONCE; use as Authorization: Bearer <token>
mcp-anywhere token --list
mcp-anywhere token --revoke t_ab12cd
mcp-anywhere token --rotate     # revokes all previous tokens; update every client
```

Scopes: exact tool names (the default for new primary tokens), group scopes
`read` / `write` / `exec`, or an explicit `*`. The old `admin` alias is no
longer issued. Scopes are enforced on every call and recorded as `actor` in
the audit log. `tools/list` is filtered per token; stdio has no token and sees
all server-enabled tools.

## Approvals and timeouts

If `approvals.mode` is `sensitive` or `all`, a tool call blocks until a human
runs `mcp-anywhere approve <id>` on the machine. Remote clients with short
timeouts will fail while waiting. Use `approvals off` for unattended
automation, or raise the client timeout where possible. See
[access-control.md](access-control.md#5-human-approvals).

## Quick connectivity checks

```bash
mcp-anywhere doctor
mcp-anywhere logs -n 50
curl -i http://127.0.0.1:8000/health           # {"status":"ok"}
curl -i http://127.0.0.1:8000/t/WRONG/mcp       # 404
curl -i http://127.0.0.1:8000/mcp               # 404 without a Bearer token
```

A `421` means the `Host` header is not allowlisted; add it with
`mcp-anywhere access host <hostname>` and restart. A `403` usually means a
cross-site `Origin`. See [troubleshooting.md](troubleshooting.md).
