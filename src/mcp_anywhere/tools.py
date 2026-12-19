"""Tool implementations, all routed through a single policy/audit gate.

Design notes
------------
* Every public method is decorated with :func:`guarded`: policy authorisation,
  human approval, timing and structured auditing happen in exactly one place.
* A tool that is not enabled is never registered with MCP (see ``server.py``),
  and :class:`~mcp_anywhere.policy.Policy` re-checks at call time.
* File operations go through :mod:`mcp_anywhere.security` (jail + self-protection
  denylist + symlink-resistant IO). The shell is deliberately NOT confined by
  the jail - that is a documented, unavoidable limitation of ``run_command``.
* Errors are converted to short, sanitised :class:`ToolError` messages; raw
  tracebacks and environment contents never reach the remote client.
"""

from __future__ import annotations

import fnmatch
import functools
import inspect
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, execution
from ._version import __version__
from .audit import AuditLogger, NullAudit
from .capabilities import ALL_TOOLS
from .policy import CALL_CONTEXT, CallContext, Policy
from .security import (
    check_command,
    decode_text,
    redact,
    resolve_path,
    safe_open_read_fd,
    safe_read_bytes,
    safe_write_bytes,
    sanitize_for_log,
    to_base64,
    truncate,
)

IS_WINDOWS = sys.platform == "win32"


class ToolError(RuntimeError):
    """Sanitised error returned to the MCP client."""

    def __init__(self, message: str, code: str = "tool_error"):
        super().__init__(message)
        self.code = code


def _safe_message(exc: BaseException) -> str:
    return sanitize_for_log(f"{type(exc).__name__}: {exc}", 400)


def guarded(name: str) -> Callable:
    """Single enforcement + audit wrapper for a tool method."""

    def decorate(fn: Callable) -> Callable:
        signature = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(self: Toolbox, *args, **kwargs):
            try:
                bound = signature.bind(self, *args, **kwargs)
                bound.apply_defaults()
            except TypeError as exc:
                raise ToolError(f"invalid arguments: {exc}", "bad_arguments") from exc
            call_args = {k: v for k, v in bound.arguments.items() if k != "self"}
            ctx: CallContext = CALL_CONTEXT.get() or CallContext()
            identity = {}
            if ctx.token_id:
                identity["token_id"] = ctx.token_id
            if ctx.session_id:
                identity["session_id"] = ctx.session_id
            started = time.monotonic()
            try:
                self.policy.authorize(name, call_args, ctx)
                result = fn(self, *args, **kwargs)
            except Exception as exc:
                duration = int((time.monotonic() - started) * 1000)
                code = getattr(exc, "code", "internal_error")
                message = _safe_message(exc)
                self.audit.tool_call(name, call_args, "error", duration_ms=duration,
                                     request_id=ctx.request_id, actor=ctx.actor,
                                     client=ctx.client_short, error=message, code=code,
                                     **identity)
                if isinstance(exc, ToolError):
                    raise
                raise ToolError(message, code) from exc
            duration = int((time.monotonic() - started) * 1000)
            self.audit.tool_call(name, call_args, "ok", duration_ms=duration,
                                 request_id=ctx.request_id, actor=ctx.actor,
                                 client=ctx.client_short, **identity)
            return result

        # functools.wraps copies __wrapped__, which would make inspect.signature
        # report the unbound method (with `self`) to FastMCP. Expose the exact
        # client-visible signature instead.
        wrapper.__signature__ = signature.replace(
            parameters=[p for p in signature.parameters.values() if p.name != "self"]
        )
        return wrapper

    return decorate


def _json(payload: dict) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")


# Environment variables that must never be inherited by an agent-launched shell.
_SENSITIVE_ENV_MARKERS = (
    "TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "CREDENTIAL",
    "PRIVATE_KEY", "AUTHTOKEN", "SESSION", "COOKIE",
)
_SENSITIVE_ENV_PREFIXES = (
    "MCP_", "NGROK_", "CLOUDFLARE_", "TAILSCALE_", "AWS_", "AZURE_", "GCP_",
    "GOOGLE_", "OPENAI_", "ANTHROPIC_", "GITHUB_", "GH_", "SUPABASE_",
)


def scrubbed_environment() -> dict[str, str]:
    env = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper.startswith(_SENSITIVE_ENV_PREFIXES):
            continue
        if any(marker in upper for marker in _SENSITIVE_ENV_MARKERS):
            continue
        env[key] = value
    env["MCP_ANYWHERE_CHILD"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    return env


class Toolbox:
    """All agent-callable operations. One instance per server process."""

    def __init__(self, cfg: dict, audit: AuditLogger | None = None,
                 policy: Policy | None = None, approvals=None):
        self.cfg = config.validate_config(cfg)
        self.audit = audit if audit is not None else NullAudit()
        self.policy = policy or Policy(self.cfg, audit=self.audit, approvals=approvals)
        self._semaphore = threading.BoundedSemaphore(
            int(self.cfg["max_concurrent_commands"])
        )

    # -- helpers ------------------------------------------------------------
    def _roots(self) -> list[str]:
        return list(self.cfg.get("allowed_roots") or [])

    def _resolve(self, path: str, must_exist: bool = False,
                 for_write: bool = False) -> Path:
        return resolve_path(path, self._roots(), must_exist=must_exist,
                            denied_roots=self.cfg.get("denied_roots") or [],
                            for_write=for_write)

    def _still_allowed(self, path: Path) -> bool:
        try:
            resolve_path(str(path), self._roots(),
                        denied_roots=self.cfg.get("denied_roots") or [])
            return True
        except (ValueError, PermissionError, OSError):
            return False

    def _default_cwd(self, cwd: str) -> Path:
        if cwd:
            workdir = self._resolve(cwd, must_exist=True)
        else:
            roots = self._roots()
            workdir = Path(roots[0]).expanduser().resolve() if roots else Path.home()
            if not workdir.is_dir():
                workdir = Path.home()
        if not workdir.is_dir():
            raise NotADirectoryError(f"{workdir} is not a directory")
        return workdir

    # -- read ----------------------------------------------------------------
    @guarded("read_file")
    def read_file(self, path: str, offset: int = 0, max_bytes: int = 0) -> str:
        offset = max(0, int(offset))
        limit = int(max_bytes) if max_bytes else int(self.cfg["max_read_bytes"])
        limit = max(1, min(limit, int(self.cfg["max_read_bytes"])))
        target = self._resolve(path, must_exist=True)
        if target.is_dir():
            raise IsADirectoryError("path is a directory; use list_dir")
        data, size = safe_read_bytes(target, offset + limit)
        data = data[offset:]
        if decode_text(data) is None:
            return (f"{target.name} is binary ({size} bytes). "
                    f"base64 of first {len(data)} bytes:\n{to_base64(data)}")
        text = data.decode("utf-8", "replace")
        if offset + len(data) < size:
            text += f"\n\n... [truncated at {offset + len(data)} of {size} bytes]"
        if offset:
            text = f"... [starting at byte {offset}]\n" + text
        return text

    @guarded("list_dir")
    def list_dir(self, path: str, recursive: bool = False, pattern: str = "",
                 max_entries: int = 0) -> str:
        target = self._resolve(path, must_exist=True)
        if not target.is_dir():
            raise NotADirectoryError("path is not a directory")
        cap = int(max_entries) if max_entries else int(self.cfg["max_list_entries"])
        cap = max(1, min(cap, int(self.cfg["max_list_entries"])))
        entries: list[dict] = []
        truncated = False

        if recursive:
            scanned = 0
            for root, dirs, files in os.walk(target, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))[:200]
                for name in sorted(files):
                    scanned += 1
                    if scanned > 20000 or len(entries) >= cap:
                        truncated = True
                        break
                    full = Path(root) / name
                    if not self._still_allowed(full):
                        continue
                    if pattern and not fnmatch.fnmatch(name, pattern):
                        continue
                    try:
                        stat = full.stat()
                        entries.append({
                            "path": str(full.relative_to(target)),
                            "size": stat.st_size,
                            "modified": _iso(stat.st_mtime),
                        })
                    except OSError:
                        continue
                if truncated:
                    break
        else:
            with os.scandir(target) as iterator:
                for entry in sorted(iterator, key=lambda e: e.name):
                    if len(entries) >= cap:
                        truncated = True
                        break
                    if pattern and not fnmatch.fnmatch(entry.name, pattern):
                        continue
                    try:
                        stat = entry.stat(follow_symlinks=False)
                        entries.append({
                            "name": entry.name,
                            "type": ("dir" if entry.is_dir(follow_symlinks=False)
                                     else "link" if entry.is_symlink() else "file"),
                            "size": stat.st_size,
                            "modified": _iso(stat.st_mtime),
                        })
                    except OSError as exc:
                        entries.append({"name": entry.name, "error": str(exc)[:120]})
        return _json({"path": str(target), "entries": entries,
                      "count": len(entries), "truncated": truncated})

    @guarded("stat_path")
    def stat_path(self, path: str) -> str:
        target = self._resolve(path, must_exist=True)
        stat = target.stat(follow_symlinks=False)
        kind = "dir" if target.is_dir() else "link" if target.is_symlink() else "file"
        return _json({"path": str(target), "type": kind, "size": stat.st_size,
                     "mode": oct(stat.st_mode & 0o777), "links": stat.st_nlink,
                     "modified": _iso(stat.st_mtime), "created": _iso(stat.st_ctime)})

    @guarded("hash_file")
    def hash_file(self, path: str) -> str:
        import hashlib
        target = self._resolve(path, must_exist=True)
        if target.is_dir():
            raise IsADirectoryError("cannot hash a directory")
        digest = hashlib.sha256()
        total = 0
        fd = safe_open_read_fd(target)
        try:
            with os.fdopen(fd, "rb", closefd=False) as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    digest.update(chunk)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        return _json({"path": str(target), "sha256": digest.hexdigest(),
                      "bytes": total})

    @guarded("search_files")
    def search_files(self, path: str, pattern: str = "*",
                     content_query: str = "", max_results: int = 0) -> str:
        if not isinstance(pattern, str) or len(pattern) > 256:
            raise ValueError("invalid glob pattern")
        if not isinstance(content_query, str) or len(content_query) > 256:
            raise ValueError("invalid content query")
        target = self._resolve(path, must_exist=True)
        if not target.is_dir():
            raise NotADirectoryError("path is not a directory")
        cap = int(max_results) if max_results else int(self.cfg["max_search_results"])
        cap = max(1, min(cap, int(self.cfg["max_search_results"])))
        matches: list[dict] = []
        scanned = 0
        byte_cap = min(int(self.cfg["max_read_bytes"]), 2 * 1024 * 1024)
        for root, dirs, files in os.walk(target, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))[:200]
            for name in sorted(files):
                scanned += 1
                if scanned > 10000 or len(matches) >= cap:
                    break
                if not fnmatch.fnmatch(name, pattern):
                    continue
                full = Path(root) / name
                if not self._still_allowed(full):
                    continue
                entry: dict[str, Any] = {"path": str(full.relative_to(target))}
                if content_query:
                    try:
                        fd = safe_open_read_fd(full)
                        try:
                            with os.fdopen(fd, "rb", closefd=False) as handle:
                                blob = handle.read(byte_cap)
                        finally:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                        if b"\x00" in blob:
                            continue
                        text = blob.decode("utf-8", "replace")
                        index = text.find(content_query)
                        if index < 0:
                            continue
                        line = text.count("\n", 0, index) + 1
                        excerpt = text[max(0, index - 80): index + len(content_query) + 80]
                        entry["line"] = line
                        entry["excerpt"] = truncate(excerpt.replace("\n", " "), 200)
                    except OSError:
                        continue
                matches.append(entry)
            if scanned > 10000 or len(matches) >= cap:
                break
        return _json({"path": str(target), "matches": matches,
                      "count": len(matches), "scanned": scanned,
                      "truncated": len(matches) >= cap or scanned > 10000})

    # -- write ---------------------------------------------------------------
    @guarded("write_file")
    def write_file(self, path: str, content: str, append: bool = False) -> str:
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        data = content.encode("utf-8")
        limit = int(self.cfg["max_write_bytes"])
        if len(data) > limit:
            raise ValueError(f"content exceeds the {limit}-byte write limit")
        target = self._resolve(path, for_write=True)
        safe_write_bytes(target, data, bool(append))
        return _json({"path": str(target), "bytes": len(data),
                     "append": bool(append), "atomic": not append})

    @guarded("replace_in_file")
    def replace_in_file(self, path: str, old: str, new: str,
                        max_replacements: int = 0) -> str:
        if not isinstance(old, str) or not old:
            raise ValueError("old must be a non-empty string")
        if not isinstance(new, str):
            raise ValueError("new must be a string")
        target = self._resolve(path, must_exist=True, for_write=True)
        limit = int(self.cfg["max_write_bytes"])
        data, size = safe_read_bytes(target, limit + 1)
        if size > limit:
            raise ValueError(f"file is larger than the {limit}-byte write limit")
        text = decode_text(data)
        if text is None:
            raise ValueError("cannot edit a binary file")
        count = text.count(old)
        if count == 0:
            raise ValueError("old text not found")
        cap = int(max_replacements) if max_replacements else count
        updated = text.replace(old, new, cap)
        safe_write_bytes(target, updated.encode("utf-8"), append=False)
        return _json({"path": str(target), "replacements": min(count, cap),
                     "occurrences": count, "atomic": True})

    @guarded("delete_path")
    def delete_path(self, path: str, recursive: bool = False) -> str:
        target = self._resolve(path, must_exist=True)
        if target == Path.home().resolve() or target == Path(target.anchor):
            raise PermissionError("refusing to delete a home or filesystem root")
        for root in self._roots():
            if target == Path(root).expanduser().resolve():
                raise PermissionError("refusing to delete an allowed root")
        if target.is_dir():
            if not recursive:
                raise ValueError("directory deletion requires recursive=true")
            shutil.rmtree(target)  # does not follow symlinks
        else:
            target.unlink()
        return _json({"path": str(target), "deleted": True})

    @guarded("copy_path")
    def copy_path(self, src: str, dst: str) -> str:
        source = self._resolve(src, must_exist=True)
        destination = self._resolve(dst, for_write=True)
        if source.is_dir():
            raise IsADirectoryError("only files can be copied")
        if source == destination:
            raise ValueError("source and destination are the same")
        size = source.stat().st_size
        if size > int(self.cfg["max_write_bytes"]):
            raise ValueError("source file exceeds the write limit")
        data, _ = safe_read_bytes(source, int(self.cfg["max_write_bytes"]))
        safe_write_bytes(destination, data, append=False)
        return _json({"src": str(source), "dst": str(destination), "bytes": len(data)})

    @guarded("move_path")
    def move_path(self, src: str, dst: str) -> str:
        source = self._resolve(src, must_exist=True)
        destination = self._resolve(dst, for_write=True)
        if source == destination:
            raise ValueError("source and destination are the same")
        destination.parent.mkdir(parents=True, exist_ok=True)
        os.replace(source, destination)
        return _json({"src": str(source), "dst": str(destination), "moved": True})

    # -- exec ----------------------------------------------------------------
    def _plan(self, factory) -> execution.ExecutionPlan:
        try:
            return factory()
        except execution.ExecutionUnavailable as exc:
            raise ToolError(str(exc), "backend_unavailable") from exc

    def _execute_plan(self, plan: execution.ExecutionPlan, workdir: Path,
                      timeout: int, display: dict[str, Any]) -> str:
        if not self._semaphore.acquire(timeout=max(1, timeout)):
            raise ToolError("too many commands are already running", "busy")
        started = time.monotonic()
        timed_out = False
        try:
            kwargs: dict[str, Any] = {
                "shell": plan.shell,
                "cwd": str(workdir),
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "stdin": subprocess.DEVNULL,
                "env": scrubbed_environment(),
            }
            if IS_WINDOWS:
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["start_new_session"] = True
            target: Any = plan.argv[0] if plan.shell else plan.argv
            proc = subprocess.Popen(target, **kwargs)
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill_process_tree(proc)
                stdout, stderr = proc.communicate(timeout=5)
        finally:
            self._semaphore.release()

        limit = int(self.cfg["max_output_chars"])
        out = (stdout or b"").decode("utf-8", "replace")
        err = (stderr or b"").decode("utf-8", "replace")
        payload = {
            "cwd": str(workdir),
            "backend": plan.backend,
            "isolated": plan.isolated,
            "exit_code": proc.returncode,
            "stdout": truncate(redact(out), limit),
            "stderr": truncate(redact(err), limit),
            "stdout_truncated": len(out) > limit,
            "stderr_truncated": len(err) > limit,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "timed_out": timed_out,
            "process_group_killed": timed_out,
        }
        payload.update(display)
        return _json(payload)

    @guarded("run_command")
    def run_command(self, command: str, cwd: str = "",
                    timeout_seconds: int = 0) -> str:
        check_command(command, self.cfg)
        workdir = self._default_cwd(cwd)
        timeout = int(timeout_seconds) or int(self.cfg["command_timeout"])
        timeout = max(1, min(timeout, int(self.cfg["max_command_timeout"])))
        plan = self._plan(lambda: execution.plan_command(
            command, self.cfg, workdir, self.cfg["allowed_roots"],
            self.cfg["denied_roots"]))
        return self._execute_plan(
            plan, workdir, timeout,
            {"command": redact(command)[:2000],
             "warning": None if plan.isolated else
             "legacy shell backend is NOT isolated"})

    @guarded("run_argv")
    def run_argv(self, argv: list[str], cwd: str = "",
                 timeout_seconds: int = 0, backend: str = "") -> str:
        """Structured argv execution: no shell, no metacharacter surprises."""
        try:
            clean = execution.validate_argv(argv, self.cfg)
        except ValueError as exc:
            raise ToolError(str(exc), "bad_arguments") from exc
        # Command policy matches against the plain joined form (denylist
        # substrings and allowlist heads still apply; no shell parses it).
        check_command(" ".join(clean), self.cfg)
        workdir = self._default_cwd(cwd)
        timeout = int(timeout_seconds) or int(self.cfg["command_timeout"])
        timeout = max(1, min(timeout, int(self.cfg["max_command_timeout"])))
        plan = self._plan(lambda: execution.plan_argv(
            clean, self.cfg, workdir, self.cfg["allowed_roots"],
            self.cfg["denied_roots"], requested=backend))
        return self._execute_plan(plan, workdir, timeout,
                                  {"argv": clean})

    @staticmethod
    def _kill_process_tree(proc: subprocess.Popen) -> None:
        """Kill the shell AND its children (``subprocess.run(timeout=)`` does not)."""
        if IS_WINDOWS:
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                               capture_output=True, timeout=10)
            except (OSError, subprocess.SubprocessError):
                proc.kill()
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError):
            try:
                proc.kill()
            except OSError:
                pass

    # -- meta ----------------------------------------------------------------
    @guarded("server_info")
    def server_info(self) -> str:
        summary = self.policy.summary()
        summary.update({
            "server": "MCPANYWHERE",
            "version": __version__,
            "limits": {
                "max_read_bytes": self.cfg["max_read_bytes"],
                "max_write_bytes": self.cfg["max_write_bytes"],
                "max_output_chars": self.cfg["max_output_chars"],
                "command_timeout": self.cfg["command_timeout"],
                "max_command_timeout": self.cfg["max_command_timeout"],
                "max_concurrent_commands": self.cfg["max_concurrent_commands"],
                "max_body_bytes": self.cfg["max_body_bytes"],
            },
            "audit_enabled": bool(self.cfg["audit"]["enabled"]),
            "documentation": "https://github.com/teaphile/mcpaw",
        })
        return _json(summary)

    @guarded("system_info")
    def system_info(self) -> str:
        # Redacted by design: no hostname, username, IP or environment values.
        return _json({
            "os": platform.system(),
            "arch": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "server_uptime_s": int(time.monotonic()),
        })

    # -- introspection -------------------------------------------------------
    def call(self, name: str, arguments: dict) -> str:
        """Invoke a tool by name (used by the stdio transport and tests)."""
        if name not in ALL_TOOLS:
            raise ToolError("unknown tool", "unknown_tool")
        fn = getattr(self, name, None)
        if fn is None:
            raise ToolError("tool is not implemented", "not_implemented")
        return fn(**(arguments or {}))
