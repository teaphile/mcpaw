import asyncio

import httpx

from mcp_anywhere import config
from mcp_anywhere.audit import NullAudit
from mcp_anywhere.middleware import (
    AllowedHosts,
    AuthMiddleware,
    BodyLimitMiddleware,
    HostGuardMiddleware,
    RateLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from mcp_anywhere.secrets import StaticTokenStore

TOKEN = "a" * 40


async def _ok_app(scope, receive, send):
    body = scope["path"].encode("utf-8")
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": body})


def _client(app, base="http://127.0.0.1:8000"):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=base)


def _auth_app(inner=None, cfg=None):
    cfg = cfg or config.validate_config({})
    return AuthMiddleware(inner or _ok_app, StaticTokenStore(TOKEN), cfg, audit=NullAudit())


def test_auth_path_and_bearer():
    app = _auth_app(cfg=config.validate_config({"health_public": True}))

    async def run():
        async with _client(app) as client:
            ok = await client.get(f"/t/{TOKEN}/mcp")
            assert ok.status_code == 200 and ok.text == f"/t/{TOKEN}/mcp"
            assert (await client.get("/t/wrong/mcp")).status_code == 404
            assert (await client.get("/mcp")).status_code == 404
            assert (await client.get("/health")).status_code == 200
            bearer = await client.get("/mcp", headers={"AUTHORIZATION": f"Bearer {TOKEN}"})
            assert bearer.status_code == 200
            assert (await client.get("/mcp", headers={"authorization": "Bearer wrong"})).status_code == 404

    asyncio.run(run())


def test_auth_root_path_keeps_prefix_for_url_for():
    seen = {}

    async def inner(scope, receive, send):
        seen["path"] = scope["path"]
        seen["root_path"] = scope.get("root_path")
        await _ok_app(scope, receive, send)

    app = _auth_app(inner)

    async def run():
        async with _client(app) as client:
            await client.get(f"/t/{TOKEN}/mcp")

    asyncio.run(run())
    assert seen["path"] == f"/t/{TOKEN}/mcp"
    assert seen["root_path"] == f"/t/{TOKEN}"


def test_health_can_require_auth():
    cfg = config.validate_config({})  # hidden by default
    app = _auth_app(cfg=cfg)

    async def run():
        async with _client(app) as client:
            assert (await client.get("/health")).status_code == 404
            assert (await client.get(f"/t/{TOKEN}/health")).status_code == 200

    asyncio.run(run())


def test_bearer_only_mode():
    cfg = config.validate_config({"auth": {
        "allow_path_token": False, "allow_bearer": True,
        "min_token_length": 16, "max_failed_per_min": 30,
    }})
    app = _auth_app(cfg=cfg)

    async def run():
        async with _client(app) as client:
            assert (await client.get(f"/t/{TOKEN}/mcp")).status_code == 404
            assert (await client.get("/mcp", headers={"authorization": f"Bearer {TOKEN}"})).status_code == 200

    asyncio.run(run())


def test_security_headers():
    app = SecurityHeadersMiddleware(_ok_app)

    async def run():
        async with _client(app) as client:
            response = await client.get("/x")
            assert response.headers["referrer-policy"] == "no-referrer"
            assert response.headers["x-frame-options"] == "DENY"
            assert response.headers["x-content-type-options"] == "nosniff"
            assert "no-store" in response.headers["cache-control"]
            assert "server" not in response.headers

    asyncio.run(run())


def test_request_id_and_generic_500():
    async def broken(scope, receive, send):
        raise RuntimeError("secret internal detail /home/user/.ssh/id_rsa")

    app = RequestContextMiddleware(broken, audit=NullAudit())

    async def run():
        async with _client(app) as client:
            response = await client.get("/x")
            assert response.status_code == 500
            assert "secret internal detail" not in response.text
            assert len(response.headers["x-request-id"]) == 16

    asyncio.run(run())


def test_allowed_hosts_patterns():
    allowed = AllowedHosts(["127.0.0.1:*", "*.trycloudflare.com", "example.com"])
    assert allowed.allows("127.0.0.1:9000")
    assert allowed.allows("abc-def.trycloudflare.com")
    assert not allowed.allows("evil.example.com")
    assert allowed.allows("example.com")
    assert not allowed.allows("example.com.evil.net")
    assert not allowed.allows("user@host")
    allowed.add_from_url("https://box.tail123.ts.net:443")
    assert allowed.allows("box.tail123.ts.net:443")


def test_host_guard_and_origin():
    allowed = AllowedHosts(["127.0.0.1:*"])
    app = HostGuardMiddleware(_ok_app, allowed, audit=NullAudit())

    async def run():
        async with _client(app) as client:
            assert (await client.get("/x")).status_code == 200
            assert (await client.get("/x", headers={"host": "evil.example.com"})).status_code == 421
            assert (await client.get("/x", headers={"origin": "https://evil.example.com"})).status_code == 403
            assert (await client.get("/x", headers={"origin": "http://127.0.0.1:8000"})).status_code == 200
            assert (await client.get("/x", headers={"sec-fetch-site": "cross-site"})).status_code == 403

    asyncio.run(run())


def test_body_limit():
    app = BodyLimitMiddleware(_ok_app, 128, audit=NullAudit())

    async def run():
        async with _client(app) as client:
            assert (await client.post("/x", content=b"x" * 100)).status_code == 200
            assert (await client.post("/x", content=b"x" * 129)).status_code == 413
            assert (await client.post("/x", content=b"x", headers={"content-length": "abc"})).status_code == 400

    asyncio.run(run())


def test_rate_limit_ignores_spoofed_forwarded_headers():
    app = RateLimitMiddleware(_ok_app, 3, trust_proxy_headers=False, audit=NullAudit())

    async def run():
        async with _client(app) as client:
            codes = []
            for index in range(6):
                response = await client.get(
                    "/x", headers={"x-forwarded-for": f"10.0.0.{index}"}
                )
                codes.append(response.status_code)
            assert codes[:3] == [200, 200, 200]
            assert codes[-1] == 429

    asyncio.run(run())


def test_rate_limit_trusts_proxy_header_only_for_loopback_peer():
    app = RateLimitMiddleware(_ok_app, 2, trust_proxy_headers=True,
                              trusted_hops=1, audit=NullAudit())

    async def run():
        async with _client(app) as client:
            for _ in range(2):
                assert (await client.get("/x", headers={"x-forwarded-for": "203.0.113.7"})).status_code == 200
            assert (await client.get("/x", headers={"x-forwarded-for": "203.0.113.7"})).status_code == 429
            assert (await client.get("/x", headers={"x-forwarded-for": "203.0.113.9"})).status_code == 200

    asyncio.run(run())


def test_auth_failure_lockout():
    app = RateLimitMiddleware(_auth_app(), 1000, max_failed_per_min=3, audit=NullAudit())

    async def run():
        async with _client(app) as client:
            codes = [(await client.get("/t/wrong/mcp")).status_code for _ in range(6)]
            assert codes[:3] == [404, 404, 404]
            assert codes[-1] == 429

    asyncio.run(run())


def test_health_can_be_public():
    cfg = config.validate_config({"health_public": True})
    app = _auth_app(cfg=cfg)

    async def run():
        async with _client(app) as client:
            assert (await client.get("/health")).status_code == 200

    asyncio.run(run())


def test_auth_context_carries_identity_and_session():
    from mcp_anywhere.policy import CALL_CONTEXT

    seen = {}

    async def inner(scope, receive, send):
        ctx = CALL_CONTEXT.get()
        seen["token_id"] = ctx.token_id if ctx else None
        seen["session_id"] = ctx.session_id if ctx else None
        seen["actor"] = ctx.actor if ctx else None
        await _ok_app(scope, receive, send)

    app = AuthMiddleware(inner, StaticTokenStore(TOKEN),
                         config.validate_config({}), audit=NullAudit())

    async def run():
        async with _client(app) as client:
            await client.get("/mcp", headers={
                "authorization": f"Bearer {TOKEN}",
                "mcp-session-id": "sess-1234",
            })
            assert seen["token_id"] == "static"
            assert seen["actor"] == "static"
            assert seen["session_id"] == "sess-1234"
            # Invalid or absent session labels degrade to "", never to
            # attacker-chosen garbage being trusted as an identity.
            await client.get("/mcp", headers={
                "authorization": f"Bearer {TOKEN}",
                "mcp-session-id": "bad session with spaces",
            })
            assert seen["session_id"] == ""
            await client.get("/mcp", headers={
                "authorization": f"Bearer {TOKEN}",
                "x-mcpanywhere-session": "custom-1",
            })
            assert seen["session_id"] == "custom-1"
            await client.get("/mcp", headers={
                "authorization": f"Bearer {TOKEN}",
            })
            assert seen["session_id"] == ""

    asyncio.run(run())
