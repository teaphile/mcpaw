"""Pure-ASGI security middleware stack.

Applied outermost -> innermost::

    RequestContext     request ids, timing, generic 500s
    SecurityHeaders    no-referrer / no-store / nosniff / CSP / frame deny
    HostGuard          Host allowlist (DNS-rebinding guard) + Origin checks
    BodyLimit          Content-Length and streamed-body caps
    RateLimit          per-client token bucket + auth-failure lockout
    Auth               path token or Bearer, constant-time, scoped
    Starlette          /health, /mcp, /sse

Rate limiting deliberately sits OUTSIDE auth: otherwise unauthenticated probes
would bypass it entirely and the 256-bit token could be brute-forced offline.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from .policy import CALL_CONTEXT, CallContext
from .secrets import TokenStore

SAFE_HEADERS: list[tuple[bytes, bytes]] = [
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store, no-cache, must-revalidate, private"),
    (b"pragma", b"no-cache"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"content-security-policy",
     b"default-src 'none'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=(), payment=()"),
    (b"x-robots-tag", b"noindex, nofollow, noarchive"),
]


def get_header(scope: dict, name: str) -> str:
    wanted = name.lower().encode("latin-1")
    for key, value in scope.get("headers", []):
        if bytes(key).lower() == wanted:
            return bytes(value).decode("latin-1", "replace")
    return ""


async def respond(send, status: int, body: bytes = b"",
                  content_type: str = "text/plain; charset=utf-8",
                  extra: list[tuple[bytes, bytes]] | None = None) -> None:
    headers = [
        (b"content-type", content_type.encode("latin-1")),
        (b"content-length", str(len(body)).encode("latin-1")),
    ]
    headers.extend(extra or [])
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _with_headers(message: dict, extra: list[tuple[bytes, bytes]]) -> dict:
    headers = list(message.get("headers", []))
    present = {bytes(k).lower() for k, _ in headers}
    for key, value in extra:
        if key.lower() not in present:
            headers.append((key, value))
    message = dict(message)
    message["headers"] = headers
    return message


# ---------------------------------------------------------------------------
# Host / Origin guard
# ---------------------------------------------------------------------------


class AllowedHosts:
    """Thread-safe host allowlist that the tunnel supervisor can extend live."""

    def __init__(self, patterns: list[str]):
        self._lock = threading.Lock()
        self._patterns: list[str] = []
        for pattern in patterns:
            self.add(pattern)

    def add(self, pattern: str) -> None:
        pattern = pattern.strip().lower()
        if not pattern or len(pattern) > 253:
            return
        if not re.fullmatch(r"(?:\*\.)?[a-z0-9._\[\]:-]+(?::\*)?", pattern):
            return
        with self._lock:
            if pattern not in self._patterns:
                self._patterns.append(pattern)

    def add_from_url(self, url: str) -> None:
        try:
            parts = urlsplit(url)
            if parts.hostname:
                self.add(parts.hostname)
                if parts.port:
                    self.add(f"{parts.hostname}:{parts.port}")
        except ValueError:
            pass

    def allows(self, host: str) -> bool:
        host = (host or "").strip().lower()
        if not host or len(host) > 300:
            return False
        if any(c in host for c in "/\\@ \t\r\n\x00"):
            return False
        # Split an optional trailing :port. IPv6 literals are bracketed.
        if host.startswith("["):
            end = host.find("]")
            if end == -1:
                return False
            hostname, port = host[:end + 1], host[end + 1:]
            port = port.lstrip(":")
        else:
            hostname, _, port = host.rpartition(":") if ":" in host else (host, "", "")
        if port and not (port.isdigit() and 1 <= int(port) <= 65535):
            return False
        with self._lock:
            patterns = list(self._patterns)
        for pattern in patterns:
            pat_host, _, pat_port = pattern.rpartition(":") if ":" in pattern else (pattern, "", "")
            if pat_port and pat_port != "*" and pat_port != port:
                continue
            if pat_host == hostname:
                return True
            if pat_host.startswith("*.") and hostname.endswith(pat_host[1:]) and hostname != pat_host[2:]:
                return True
        return False

    def patterns(self) -> list[str]:
        with self._lock:
            return list(self._patterns)


class HostGuardMiddleware:
    """Reject unexpected Host / Origin headers (DNS rebinding, CSRF)."""

    def __init__(self, app, allowed: AllowedHosts, extra_origins: list[str] | None = None,
                 audit=None):
        self.app = app
        self.allowed = allowed
        self.extra_origins = [o.rstrip("/").lower() for o in (extra_origins or [])]
        self.audit = audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        host = get_header(scope, "host")
        if not self.allowed.allows(host):
            if self.audit:
                self.audit.security("denied", "invalid_host", host=host[:120],
                                     request_id=scope.get("state", {}).get("request_id", ""))
            await respond(send, 421, b"Misdirected Request")
            return

        origin = get_header(scope, "origin").strip()
        if origin and not self._origin_ok(origin, host, scope):
            if self.audit:
                self.audit.security("denied", "invalid_origin", origin=origin[:200],
                                     request_id=scope.get("state", {}).get("request_id", ""))
            await respond(send, 403, b"Forbidden")
            return
        site = get_header(scope, "sec-fetch-site").lower()
        if site == "cross-site":
            await respond(send, 403, b"Forbidden")
            return
        await self.app(scope, receive, send)

    def _origin_ok(self, origin: str, host: str, scope: dict) -> bool:
        if len(origin) > 300 or any(c in origin for c in "\r\n\x00 "):
            return False
        try:
            parts = urlsplit(origin)
        except ValueError:
            return False
        if not parts.scheme or not parts.netloc:
            return False
        if origin.rstrip("/").lower() in self.extra_origins:
            return True
        # A same-origin browser request is fine on either scheme (TLS is
        # terminated by the tunnel; the local hop is plain HTTP).
        clean = origin.rstrip("/").lower()
        return clean in (f"http://{host}".lower(), f"https://{host}".lower())


# ---------------------------------------------------------------------------
# Security headers, request context, body limit
# ---------------------------------------------------------------------------


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def sending(message):
            if message["type"] == "http.response.start":
                message = _with_headers(message, SAFE_HEADERS)
                headers = [(k, v) for k, v in message["headers"]
                           if bytes(k).lower() != b"server"]
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, sending)


class RequestContextMiddleware:
    """Assign a request id, bound the damage from unhandled errors."""

    def __init__(self, app, audit=None):
        self.app = app
        self.audit = audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = secrets.token_hex(8)
        state = dict(scope.get("state") or {})
        state["request_id"] = request_id
        state["start"] = time.monotonic()
        scope = dict(scope)
        scope["state"] = state
        started = False

        async def sending(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message = _with_headers(message, [(b"x-request-id", request_id.encode())])
            await send(message)

        try:
            await self.app(scope, receive, sending)
        except Exception as exc:  # never leak a traceback to a remote client
            if self.audit:
                self.audit.security("error", "unhandled", request_id=request_id,
                                     error=f"{type(exc).__name__}: {exc}"[:400])
            if not started:
                await respond(sending, 500, b"Internal Server Error")


class BodyLimitMiddleware:
    def __init__(self, app, max_bytes: int, audit=None):
        self.app = app
        self.max_bytes = int(max_bytes)
        self.audit = audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = get_header(scope, "content-length")
        if declared:
            try:
                if int(declared) > self.max_bytes:
                    await respond(send, 413, b"Payload Too Large",
                                  extra=[(b"connection", b"close")])
                    return
            except ValueError:
                await respond(send, 400, b"Bad Request")
                return
        total = 0

        async def limited_receive():
            nonlocal total
            message = await receive()
            if message.get("type") == "http.request":
                total += len(message.get("body", b"") or b"")
                if total > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _BodyTooLarge:
            if self.audit:
                self.audit.security("denied", "body_limit",
                                     request_id=scope.get("state", {}).get("request_id", ""))
            await respond(send, 413, b"Payload Too Large")


class _BodyTooLarge(Exception):
    pass


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


class RateLimitMiddleware:
    """Token bucket per client with a separate auth-failure lockout.

    Proxy headers are trusted ONLY when ``trust_proxy_headers`` is enabled and
    the TCP peer is loopback (i.e. our own tunnel). Otherwise any client could
    set ``X-Forwarded-For: 1.2.3.4`` on every request and get a fresh bucket.
    """

    def __init__(self, app, per_minute: int, *, trust_proxy_headers: bool = False,
                 trusted_hops: int = 1, max_keys: int = 8192,
                 max_failed_per_min: int = 30, audit=None):
        self.app = app
        self.per_minute = max(1, int(per_minute))
        self.trust_proxy_headers = bool(trust_proxy_headers)
        self.trusted_hops = max(1, int(trusted_hops))
        self.max_keys = max(64, int(max_keys))
        self.max_failed = max(1, int(max_failed_per_min))
        self.audit = audit
        self._buckets: dict[str, list[float]] = {}
        self._failures: dict[str, list[float]] = {}
        self._last_prune = time.monotonic()

    @staticmethod
    def _loopback(peer: str) -> bool:
        try:
            return ipaddress.ip_address(peer).is_loopback
        except ValueError:
            return peer in ("::1", "localhost")

    def _client(self, scope) -> str:
        peer = (scope.get("client") or ("unknown", 0))[0]
        if self.trust_proxy_headers and self._loopback(str(peer)):
            cf = get_header(scope, "cf-connecting-ip").strip()
            if cf:
                return self._clean_ip(cf) or str(peer)
            forwarded = get_header(scope, "x-forwarded-for")
            if forwarded:
                parts = [p.strip() for p in forwarded.split(",") if p.strip()]
                if parts:
                    index = max(0, len(parts) - self.trusted_hops)
                    return self._clean_ip(parts[index]) or str(peer)
            real = get_header(scope, "x-real-ip").strip()
            if real:
                return self._clean_ip(real) or str(peer)
        return str(peer)[:64] or "unknown"

    @staticmethod
    def _clean_ip(value: str) -> str:
        value = value.strip()[:64]
        try:
            ipaddress.ip_address(value)
            return value
        except ValueError:
            return ""

    def _prune(self, now: float) -> None:
        if now - self._last_prune < 30:
            return
        self._last_prune = now
        for table in (self._buckets, self._failures):
            for key in [k for k, v in table.items() if now - v[1] > 600]:
                table.pop(key, None)
        if len(self._buckets) > self.max_keys:
            for key in sorted(self._buckets, key=lambda k: self._buckets[k][1])[
                : len(self._buckets) - self.max_keys
            ]:
                self._buckets.pop(key, None)

    def _take(self, table: dict[str, list[float]], key: str, now: float,
              rate: float, burst: float) -> bool:
        tokens, last = table.get(key, (burst, now))
        tokens = min(burst, tokens + (now - last) * rate / 60.0)
        if tokens < 1:
            table[key] = [tokens, now]
            return False
        table[key] = [tokens - 1, now]
        return True

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        now = time.monotonic()
        self._prune(now)
        key = self._client(scope)

        if not self._take(self._buckets, key, now, self.per_minute,
                          float(self.per_minute)):
            if self.audit:
                self.audit.security("denied", "rate_limit", client=key,
                                     request_id=scope.get("state", {}).get("request_id", ""))
            await respond(send, 429, b"Too Many Requests",
                          extra=[(b"retry-after", b"60")])
            return

        async def sending(message):
            if message["type"] == "http.response.start" and message["status"] in (401, 403, 404):
                record = self._failures.setdefault("f:" + key, [0.0, now, 0])
                record[0] = min(float(self.max_failed * 2), record[0] + 1)
                record[1] = now
                record[2] = 1 if record[0] >= self.max_failed else 0
            await send(message)

        # Lock out clients that keep presenting bad tokens.
        record = self._failures.get("f:" + key)
        if record and record[0] >= self.max_failed and now - record[1] < 60:
            await respond(sending, 429, b"Too Many Requests",
                          extra=[(b"retry-after", b"60")])
            return
        if record and now - record[1] >= 60:
            self._failures.pop("f:" + key, None)

        await self.app(scope, receive, sending)


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

#: MCP 2025-11-25: session ids are globally unique, visible ASCII and bounded.
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def derive_session_id(scope: dict) -> str:
    """Opaque session label for binding approvals and audit records.

    Prefers the SDK's ``Mcp-Session-Id`` header, then an explicit
    ``X-MCPANYWHERE-Session``. The value identifies a session only; authority
    always comes from the token. Invalid or absent values yield ``""``.
    """
    for name in ("mcp-session-id", "x-mcpanywhere-session"):
        raw = get_header(scope, name).strip()
        if raw and SESSION_ID_RE.match(raw):
            return raw
    return ""


class AuthMiddleware:
    """Require a valid token in the URL path prefix or an Authorization header."""

    PREFIX = "/t/"

    def __init__(self, app, store: TokenStore, cfg: dict, audit=None):
        self.app = app
        self.store = store
        self.cfg = cfg
        self.audit = audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "") or "/"
        state = scope.get("state") or {}
        request_id = state.get("request_id", "")
        client = (scope.get("client") or ("unknown", 0))[0]
        health = path == "/health" or path.startswith("/health/")

        if health and self.cfg.get("health_public", True):
            await self.app(scope, receive, send)
            return

        record = None
        method = ""
        stripped = path

        if self.cfg["auth"]["allow_path_token"] and path.startswith(self.PREFIX):
            tail = path[len(self.PREFIX):]
            candidate, sep, rest = tail.partition("/")
            if candidate and len(candidate) >= int(self.cfg["auth"]["min_token_length"]):
                record = self.store.verify(candidate)
                if record:
                    method = "path"
                    prefix = self.PREFIX + candidate
                    stripped = ("/" + rest) if sep else "/"
                    scope = dict(scope)
                    # Starlette derives the route path by removing root_path
                    # from path. Keep the FULL path here (prefix + route) and
                    # put the token prefix in root_path: routing then works and
                    # url_for() still emits URLs that keep the token prefix.
                    full_path = prefix + stripped
                    scope["path"] = full_path
                    scope["raw_path"] = full_path.encode("utf-8")
                    scope["root_path"] = prefix + (scope.get("root_path") or "")

        if record is None and self.cfg["auth"]["allow_bearer"]:
            header = get_header(scope, "authorization")
            if header[:7].lower() == "bearer ":
                candidate = header[7:].strip()
                if candidate:
                    record = self.store.verify(candidate)
                    if record:
                        method = "bearer"

        if record is None:
            if self.audit:
                self.audit.auth("failed", method=method or "none", client=str(client),
                                 request_id=request_id, path=path)
            await respond(send, 404, b"Not Found")
            return

        if self.audit:
            # Never log the token-bearing path: for path auth, log only the
            # stripped (post-prefix) route.
            self.audit.auth("ok", method=method, client=str(client),
                             request_id=request_id, actor=record.id,
                             path=stripped if method == "path" else path)

        ctx = CallContext(
            request_id=request_id,
            actor=record.id,
            scopes=list(record.scopes),
            client=str(client),
            transport="http",
            token_id=record.id,
            session_id=derive_session_id(scope),
        )
        token = CALL_CONTEXT.set(ctx)
        try:
            await self.app(scope, receive, send)
        finally:
            CALL_CONTEXT.reset(token)
