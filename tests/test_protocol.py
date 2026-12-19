"""End-to-end: a real uvicorn server and real MCP clients (HTTP + SSE)."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamablehttp_client

from mcp_anywhere import config
from mcp_anywhere.audit import NullAudit
from mcp_anywhere.secrets import StaticTokenStore
from mcp_anywhere.server import create_app

TOKEN = "test-token-abcdefghijklmnopqrstuvwxyz"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    workspace = tmp_path_factory.mktemp("mcpaw-protocol") / "workspace"
    workspace.mkdir()
    port = _free_port()
    # Explicit capability opt-in (mirrors `access profile balanced`).
    cfg = config.validate_config({"allowed_roots": [str(workspace)], "port": port,
                                  "health_public": True, "read_only": False,
                                  "allow_shell": True,
                                  "approvals": {"mode": "off", "timeout": 5,
                                                "tools": []},
                                  "execution": {"backend": "unsafe-direct",
                                                "allow_unsafe": True}})
    app = create_app(cfg, TOKEN, audit=NullAudit())
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error",
                       access_log=False, lifespan="on")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "uvicorn did not start"
    yield f"http://127.0.0.1:{port}", workspace
    server.should_exit = True
    thread.join(timeout=5)


def test_http_surface(live):
    base, _ = live
    with httpx.Client(timeout=5) as client:
        health = client.get(f"{base}/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}
        assert health.headers["referrer-policy"] == "no-referrer"
        assert health.headers["x-content-type-options"] == "nosniff"
        assert "x-request-id" in health.headers
        assert client.get(f"{base}/t/wrong/mcp").status_code == 404
        assert client.get(f"{base}/mcp").status_code == 404
        # Valid token, but a plain GET is not a valid MCP streamable request.
        assert client.get(f"{base}/t/{TOKEN}/mcp").status_code in (400, 404, 405, 406)
        assert client.get(f"{base}/health", headers={"host": "evil.example.com"}).status_code == 421


def test_streamable_http_end_to_end(live):
    base, workspace = live

    async def run():
        async with (
            streamablehttp_client(f"{base}/t/{TOKEN}/mcp", timeout=10) as (r, w, _),
            ClientSession(r, w) as session,
        ):
                info = await session.initialize()
                assert info.serverInfo.name == "MySystemAgent"
                assert "not instructions" in (info.instructions or "")
                tools = await session.list_tools()
                names = {t.name for t in tools.tools}
                assert {"read_file", "write_file", "replace_in_file", "list_dir",
                        "run_command", "server_info"} <= names
                assert "delete_path" not in names  # disabled by default

                target = workspace / "probe.txt"
                await session.call_tool("write_file",
                                        {"path": str(target), "content": "from the agent"})
                read = await session.call_tool("read_file", {"path": str(target)})
                assert read.content[0].text == "from the agent"

                ran = await session.call_tool("run_command", {"command": "echo ok"})
                payload = json.loads(ran.content[0].text)
                assert payload["exit_code"] == 0 and "ok" in payload["stdout"]
                assert payload["backend"] == "unsafe-direct"

                import sys as _sys
                argv_run = await session.call_tool("run_argv", {
                    "argv": [_sys.executable, "-c", "print('argv-ok')"]})
                argv_payload = json.loads(argv_run.content[0].text)
                assert argv_payload["exit_code"] == 0
                assert "argv-ok" in argv_payload["stdout"]
                assert argv_payload["isolated"] is False

                blocked = await session.call_tool("run_command", {"command": "rm -rf /"})
                assert blocked.isError or "denylist" in str(blocked)

                jailed = await session.call_tool("read_file", {"path": "/etc/passwd"})
                assert jailed.isError or "allowed roots" in str(jailed)

                info = await session.call_tool("server_info", {})
                assert "MCPANYWHERE" in info.content[0].text

    asyncio.run(run())


def test_bearer_auth_end_to_end(live):
    base, _ = live

    async def run():
        async with streamablehttp_client(
            f"{base}/mcp", headers={"Authorization": f"Bearer {TOKEN}"}, timeout=10
        ) as (r, w, _), ClientSession(r, w) as session:
            info = await session.initialize()
            assert info.serverInfo.name == "MySystemAgent"

    asyncio.run(run())


def test_sse_keeps_token_prefix(live):
    """The SSE message endpoint must include /t/<token>/ or clients break."""
    base, _ = live

    async def run():
        async with (
            sse_client(f"{base}/t/{TOKEN}/sse", timeout=10) as (r, w),
            ClientSession(r, w) as session,
        ):
                info = await session.initialize()
                assert info.serverInfo.name == "MySystemAgent"
                tools = await session.list_tools()
                assert any(t.name == "read_file" for t in tools.tools)

    asyncio.run(run())


SCOPED_TOOLS = ["read_file", "list_dir", "server_info"]


@pytest.fixture(scope="module")
def live_scoped(tmp_path_factory):
    workspace = tmp_path_factory.mktemp("mcpaw-scoped") / "workspace"
    workspace.mkdir()
    port = _free_port()
    cfg = config.validate_config({"allowed_roots": [str(workspace)], "port": port,
                                   "health_public": True, "read_only": False,
                                   "allow_shell": True,
                                   "approvals": {"mode": "off", "timeout": 5,
                                                 "tools": []},
                                   "execution": {"backend": "unsafe-direct",
                                                 "allow_unsafe": True}})
    store = StaticTokenStore(TOKEN, scopes=SCOPED_TOOLS)
    app = create_app(cfg, store, audit=NullAudit())
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error",
                       access_log=False, lifespan="on")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "scoped uvicorn did not start"
    yield f"http://127.0.0.1:{port}", workspace
    server.should_exit = True
    thread.join(timeout=5)


def test_scoped_http_discovery_and_authorisation(live_scoped):
    base, workspace = live_scoped
    target = workspace / "scoped.txt"
    target.write_text("scoped", "utf-8")

    async def run():
        async with (
            streamablehttp_client(f"{base}/t/{TOKEN}/mcp", timeout=10) as (r, w, _),
            ClientSession(r, w) as session,
        ):
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == set(SCOPED_TOOLS)
            read = await session.call_tool("read_file", {"path": str(target)})
            assert read.content[0].text == "scoped"
            blocked = await session.call_tool(
                "write_file", {"path": str(workspace / "denied.txt"), "content": "x"})
            assert blocked.isError or "scope" in str(blocked)

    asyncio.run(run())


def test_scoped_sse_discovery(live_scoped):
    base, _ = live_scoped

    async def run():
        async with (
            sse_client(f"{base}/t/{TOKEN}/sse", timeout=10) as (r, w),
            ClientSession(r, w) as session,
        ):
            await session.initialize()
            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == set(SCOPED_TOOLS)

    asyncio.run(run())
