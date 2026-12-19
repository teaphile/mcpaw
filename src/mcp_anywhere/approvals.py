"""Human-in-the-loop approval queue (works even when the server is a service).

The server process may be headless (systemd / LaunchAgent / Scheduled Task), so
approval cannot be a terminal prompt inside the request. Instead a pending
request is written to ``<data>/approvals/pending/<id>.json`` and the tool call
blocks until a human runs::

    mcp-anywhere approvals
    mcp-anywhere approve <id>       (or: mcp-anywhere deny <id>)
    mcp-anywhere revoke <id>        (withdraw a pending request)

Integrity properties:

* every pending request carries a SHA-256 digest of the canonical
  ``(tool, arguments)`` pair, plus the request id, token id and session id;
* decisions are written with ``O_EXCL`` so only the first decision wins;
* a decision is **one-time**: the waiting request consumes and deletes it
  before returning, so a decision file can never approve a later operation;
* a decision whose digest does not match the waiting request is rejected;
* revoking a pending request deletes both files and unblocks the waiter
  with an error.

Decisions are files in ``<data>/approvals/decisions/`` written with 0600
permissions. Only the local machine's user account can approve; a remote agent
has no way to write a decision through the MCP tools because the approvals
directory is in :func:`security.self_protected_paths`. A local same-user
process remains outside this boundary (documented limitation).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from . import config
from .security import sanitize_for_log

ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


class ApprovalError(RuntimeError):
    """Approval denied, revoked, timed out, or unavailable."""


def _check_id(approval_id: str) -> str:
    if not isinstance(approval_id, str) or not ID_RE.match(approval_id):
        raise ValueError("invalid approval id")
    return approval_id


def approval_digest(tool: str, args: dict[str, Any]) -> str:
    """Canonical SHA-256 over the exact operation (tool + arguments).

    ``sort_keys`` and tight separators make the encoding deterministic; no
    sanitisation or truncation is applied so distinct arguments can never
    collapse to the same digest.
    """
    payload = json.dumps(
        {"tool": str(tool),
         "args": {str(k): args[k] for k in sorted(args, key=str)}},
        sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ApprovalQueue:
    def __init__(self, base: Path | None = None):
        self.base = base or config.approvals_dir()
        self.pending = self.base / "pending"
        self.decisions = self.base / "decisions"
        self.pending.mkdir(parents=True, exist_ok=True)
        self.decisions.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            for directory in (self.base, self.pending, self.decisions):
                try:
                    os.chmod(directory, 0o700)
                except OSError:
                    pass

    def _write(self, path: Path, payload: dict) -> None:
        config.atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    # token_id is an identifier, not a credential (B107 false positive).
    def request(self, tool: str, args: dict[str, Any], timeout: float = 120,
                request_id: str = "", actor: str = "", client: str = "",
                token_id: str = "",  # nosec B107
                session_id: str = "") -> bool:
        """Block until a human approves/denies. Returns True only on approval."""
        approval_id = "a_" + secrets.token_hex(8)
        digest = approval_digest(tool, args)
        now = time.time()
        payload = {
            "id": approval_id,
            "created": now,
            "tool": tool,
            "digest": digest,
            "args": {k: sanitize_for_log(str(v), 600)
                     for k, v in list(args.items())[:16]},
            "request_id": request_id,
            "actor": actor,
            "client": client,
            "token_id": token_id,
            "session_id": session_id,
            "expires": now + max(0.2, float(timeout)),
        }
        pending_file = self.pending / f"{approval_id}.json"
        decision_file = self.decisions / f"{approval_id}.json"
        self._write(pending_file, payload)
        deadline = now + max(0.2, float(timeout))
        try:
            while time.time() < deadline:
                if not pending_file.exists():
                    # Someone (operator or cleanup) removed the request while
                    # we were waiting: revocation wins over a late decision.
                    raise ApprovalError("the approval request was revoked")
                if decision_file.exists():
                    try:
                        decision = json.loads(decision_file.read_text("utf-8"))
                    except (OSError, ValueError):
                        decision = {}
                    if (decision.get("id") != approval_id
                            or decision.get("digest") != digest):
                        raise ApprovalError(
                            "approval decision did not match this request"
                        )
                    # One-time consumption: the decision is deleted before it
                    # can ever approve a second operation.
                    try:
                        decision_file.unlink()
                    except FileNotFoundError as exc:
                        raise ApprovalError(
                            "approval decision was already consumed"
                        ) from exc
                    if decision.get("decision") == "approve":
                        return True
                    raise ApprovalError("the request was denied by the local operator")
                time.sleep(0.25)
        finally:
            try:
                pending_file.unlink(missing_ok=True)
            except OSError:
                pass
        raise ApprovalError(f"approval timed out after {int(timeout)}s")

    def list_pending(self) -> list[dict]:
        out: list[dict] = []
        for path in sorted(self.pending.glob("*.json")):
            try:
                item = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(item, dict):
                continue
            if float(item.get("expires") or 0) < time.time():
                try:
                    path.unlink()
                except OSError:
                    pass
                continue
            out.append(item)
        return out

    def decide(self, approval_id: str, decision: str, by: str = "cli") -> bool:
        _check_id(approval_id)
        if decision not in ("approve", "deny"):
            raise ValueError("decision must be approve or deny")
        pending_file = self.pending / f"{approval_id}.json"
        try:
            pending = json.loads(pending_file.read_text("utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(pending, dict):
            return False
        if float(pending.get("expires") or 0) < time.time():
            try:
                pending_file.unlink(missing_ok=True)
            except OSError:
                pass
            return False
        payload = {
            "id": approval_id,
            "decision": decision,
            "by": by,
            "at": time.time(),
            "digest": pending.get("digest", ""),
            "tool": pending.get("tool", ""),
        }
        decision_file = self.decisions / f"{approval_id}.json"
        # O_EXCL: the first decision wins; a second one can never be written.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(decision_file, flags, 0o600)
        except FileExistsError:
            return False
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(payload, indent=2, sort_keys=True) + "\n")
                     .encode("utf-8"))
        finally:
            os.close(fd)
        return True

    def approve(self, approval_id: str, by: str = "cli") -> bool:
        return self.decide(approval_id, "approve", by)

    def deny(self, approval_id: str, by: str = "cli") -> bool:
        return self.decide(approval_id, "deny", by)

    def revoke(self, approval_id: str) -> bool:
        """Withdraw a pending request (and any undecided decision)."""
        _check_id(approval_id)
        removed = False
        for directory in (self.pending, self.decisions):
            path = directory / f"{approval_id}.json"
            try:
                path.unlink()
                removed = True
            except FileNotFoundError:
                continue
            except OSError:
                continue
        return removed

    def deny_all_pending(self, by: str = "shutdown") -> int:
        count = 0
        for item in self.list_pending():
            try:
                if self.deny(item["id"], by):
                    count += 1
            except (KeyError, ValueError, OSError):
                continue
        return count

    def cleanup(self, max_age: float = 7 * 86400) -> int:
        removed = 0
        cutoff = time.time() - max_age
        for directory in (self.pending, self.decisions):
            for path in directory.glob("*.json"):
                try:
                    if path.stat().st_mtime < cutoff:
                        path.unlink()
                        removed += 1
                except OSError:
                    continue
        return removed
