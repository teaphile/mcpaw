"""Capability policy: which tools exist, who may call them, and under what
conditions.

This is the single enforcement point used by :class:`~mcp_anywhere.tools.Toolbox`
and :func:`~mcp_anywhere.server.build_mcp`. A tool that is not enabled is not
even registered with the MCP server, so a client cannot discover or invoke it.
"""

from __future__ import annotations

import contextvars
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .approvals import ApprovalError, ApprovalQueue
from .capabilities import (  # noqa: F401 - public re-exports
    ALL_TOOLS,
    CORE_TOOLS,
    TOOL_SPECS,
    ToolSpec,
    scope_allows,
)

#: Set by the auth middleware for every HTTP request; read by the (thread-pooled)
#: tool implementations. anyio copies contextvars into worker threads.
CALL_CONTEXT: contextvars.ContextVar[CallContext | None] = contextvars.ContextVar(
    "mcp_anywhere_call_context", default=None
)


class PolicyError(PermissionError):
    """Policy refused the call. ``code`` is a stable machine-readable label."""

    def __init__(self, message: str, code: str = "denied"):
        super().__init__(message)
        self.code = code


class QuotaExceeded(PolicyError):
    def __init__(self, message: str):
        super().__init__(message, "quota_exceeded")


class ApprovalDenied(PolicyError):
    def __init__(self, message: str):
        super().__init__(message, "approval_denied")


@dataclass
class CallContext:
    request_id: str = ""
    actor: str = ""
    scopes: list[str] = field(default_factory=lambda: list(ALL_TOOLS))
    client: str = ""
    transport: str = "http"
    #: Token registry id ("stdio" for the stdio transport).
    token_id: str = ""
    #: Opaque per-session label (Mcp-Session-Id or X-MCPANYWHERE-Session).
    #: Client-provided: it identifies a session for binding/audit, it never
    #: grants authority by itself.
    session_id: str = ""

    @property
    def client_short(self) -> str:
        return self.client[:64]


class Policy:
    """Evaluate capability, approval and quota rules for a tool call."""

    def __init__(self, cfg: dict, audit=None, approvals: ApprovalQueue | None = None):
        self.cfg = cfg
        self.audit = audit
        self.approvals = approvals or ApprovalQueue()
        self._lock = threading.Lock()
        self._hour = int(time.time() // 3600)
        self._calls = 0

    # -- discovery ----------------------------------------------------------
    def enabled_tools(self, scopes: list[str] | None = None) -> list[str]:
        scopes = scopes or ["*"]
        allow = {str(t) for t in (self.cfg["tools"]["allow"] or [])}
        deny = {str(t) for t in (self.cfg["tools"]["deny"] or [])}
        out: list[str] = []
        for name, spec in TOOL_SPECS.items():
            if allow and name not in allow:
                continue
            if name in deny:
                continue
            if self.cfg["read_only"] and (spec.destructive or spec.needs_shell):
                continue
            if spec.needs_shell and not self.cfg["allow_shell"]:
                continue
            if not scope_allows(scopes, spec.scope, name):
                continue
            out.append(name)
        return out

    def is_enabled(self, tool: str, scopes: list[str] | None = None) -> bool:
        return tool in self.enabled_tools(scopes)

    # -- enforcement ---------------------------------------------------------
    def authorize(self, tool: str, args: dict[str, Any], ctx: CallContext) -> None:
        spec = TOOL_SPECS.get(tool)
        if spec is None:
            raise PolicyError("unknown tool", "unknown_tool")
        if not scope_allows(ctx.scopes, spec.scope, tool):
            raise PolicyError(f"token scope '{spec.scope}' is required for {tool}",
                              "scope_denied")
        if not self.is_enabled(tool, ctx.scopes):
            raise PolicyError(
                f"tool '{tool}' is not enabled by this server's access policy",
                "tool_disabled",
            )
        if self.cfg["read_only"] and spec.destructive:
            raise PolicyError("server is in read-only mode", "read_only")
        if spec.needs_shell and not self.cfg["allow_shell"]:
            raise PolicyError("shell execution is disabled", "shell_disabled")
        self._check_quota()
        self._check_approval(tool, args, spec, ctx)

    def _check_quota(self) -> None:
        limit = int(self.cfg["quota"]["max_calls_per_hour"])
        if limit <= 0:
            return
        hour = int(time.time() // 3600)
        with self._lock:
            if hour != self._hour:
                self._hour, self._calls = hour, 0
            if self._calls >= limit:
                raise QuotaExceeded(
                    f"hourly tool-call quota of {limit} reached; try again next hour"
                )
            self._calls += 1

    def _check_approval(self, tool: str, args: dict, spec: ToolSpec,
                        ctx: CallContext) -> None:
        mode = self.cfg["approvals"]["mode"]
        if mode == "off":
            return
        if mode == "sensitive" and not (spec.destructive or spec.needs_shell):
            return
        configured = set(self.cfg["approvals"]["tools"])
        if configured and mode == "sensitive" and tool not in configured:
            return
        timeout = int(self.cfg["approvals"]["timeout"])
        if self.audit:
            self.audit.security("pending", "approval", tool=tool,
                                 request_id=ctx.request_id, actor=ctx.actor,
                                 token_id=ctx.token_id, session_id=ctx.session_id)
        try:
            approved = self.approvals.request(
                tool, args, timeout=timeout, request_id=ctx.request_id,
                actor=ctx.actor, client=ctx.client_short,
                token_id=ctx.token_id, session_id=ctx.session_id,
            )
        except ApprovalError as exc:
            if self.audit:
                self.audit.security("denied", "approval", tool=tool, reason=str(exc),
                                     request_id=ctx.request_id,
                                     token_id=ctx.token_id,
                                     session_id=ctx.session_id)
            raise ApprovalDenied(str(exc)) from exc
        if not approved:
            raise ApprovalDenied("approval was not granted")
        if self.audit:
            self.audit.security("approved", "approval", tool=tool,
                                 request_id=ctx.request_id,
                                 token_id=ctx.token_id,
                                 session_id=ctx.session_id)

    # -- reporting -----------------------------------------------------------
    def summary(self) -> dict:
        enabled = self.enabled_tools()
        return {
            "profile": self.cfg["profile"],
            "read_only": bool(self.cfg["read_only"]),
            "shell": bool(self.cfg["allow_shell"]),
            "command_policy": self.cfg["command_policy"]["mode"],
            "approval_mode": self.cfg["approvals"]["mode"],
            "approval_timeout_s": self.cfg["approvals"]["timeout"],
            "allowed_roots": list(self.cfg["allowed_roots"]) or ["(unrestricted)"],
            "denied_roots": list(self.cfg["denied_roots"]),
            "rate_limit_per_min": self.cfg["rate_limit_per_min"],
            "quota_per_hour": self.cfg["quota"]["max_calls_per_hour"],
            "enabled_tools": enabled,
            "disabled_tools": [t for t in ALL_TOOLS if t not in enabled],
        }

    def access_matrix(self) -> list[tuple[str, str, str, bool]]:
        enabled = set(self.enabled_tools())
        return [
            (spec.name, spec.group, spec.scope, spec.name in enabled)
            for spec in TOOL_SPECS.values()
        ]
