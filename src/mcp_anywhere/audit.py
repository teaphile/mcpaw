"""Structured, hash-chained JSONL audit trail.

Every tool call, authentication failure, configuration change, token rotation
and approval decision is recorded. Entries are single-line JSON so they can be
piped into ``jq`` / a SIEM without ambiguity, and every string is sanitised to
prevent newline injection (log forging) and secret leakage.

Each record carries ``seq``, ``prev_hash`` and ``hash``:

* ``hash`` is SHA-256 over the canonical JSON of the record without ``hash``;
* ``prev_hash`` links to the previous record's ``hash`` (``GENESIS`` at the
  start of a chain);
* :func:`verify_chain` recomputes the chain across rotation segments and
  reports tampering, deletion or reordering.

Honest scope: the chain is local and unkeyed. A same-user attacker who can
rewrite the whole file can rebuild a valid chain; what the chain *does*
detect is partial edits, deletions and reordering. No signature, remote
forwarding or WORM storage exists in this release (see SECURITY_REVIEW.md).

Writers serialise through a side lock file (``flock`` on POSIX) so the service
and the CLI can append concurrently without breaking the chain. On platforms
without ``flock`` the chain assumes a single writer per audit file.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .security import sanitize_for_log

#: prev_hash of the first record in a chain.
GENESIS = "0" * 64
#: How much of the tail we scan to resume a chain.
_TAIL_BYTES = 64 * 1024


def _clean(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "<nested>"
    if isinstance(value, str):
        return sanitize_for_log(value, 1200)
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, dict):
        return {sanitize_for_log(str(k), 80): _clean(v, depth + 1)
                for k, v in list(value.items())[:40]}
    if isinstance(value, (list, tuple)):
        return [_clean(v, depth + 1) for v in list(value)[:40]]
    return sanitize_for_log(str(value), 200)


def _record_hash(record: dict) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _segment_paths(path: Path, backups: int) -> list[Path]:
    """Rotation segments, oldest first."""
    out: list[Path] = []
    for index in range(max(0, backups), 0, -1):
        candidate = path.with_name(f"{path.name}.{index}")
        if candidate.exists() and candidate.is_file():
            out.append(candidate)
    if path.exists() and path.is_file():
        out.append(path)
    return out


def _tail_state(path: Path, backups: int) -> tuple[int, str]:
    """Return ``(seq, hash)`` of the newest chained record, else genesis."""
    for segment in reversed(_segment_paths(path, backups)):
        try:
            size = segment.stat().st_size
            if size <= 0:
                continue
            with open(segment, "rb") as handle:
                handle.seek(max(0, size - _TAIL_BYTES))
                chunk = handle.read()
        except OSError:
            continue
        lines = chunk.split(b"\n")
        # The final element is either "" (file ends with a newline) or a
        # partial line from an interrupted write; only complete lines count.
        complete = lines[:-1]
        for raw in reversed(complete):
            if not raw.strip():
                continue
            try:
                record = json.loads(raw)
                return int(record["seq"]), str(record["hash"])
            except (ValueError, KeyError, TypeError):
                continue  # legacy or corrupt line: keep scanning backwards
        # Segment had only legacy/corrupt lines: keep scanning older segments.
    return 0, GENESIS


def verify_chain(path: Path | None = None, backups: int | None = None) -> dict:
    """Recompute the audit hash chain. Returns a machine-readable report.

    ``ok`` is True only when every chained record hashes correctly and links
    to its predecessor in order. Legacy pre-chain records are tolerated only
    before the chain starts.
    """
    from . import config

    path = path or config.audit_path()
    if backups is None:
        try:
            backups = int((config.load_config(strict=False).get("audit")
                           or {}).get("backups", 3))
        except Exception:  # noqa: BLE001 - verification must not raise
            backups = 3
    report: dict[str, Any] = {
        "ok": True, "records": 0, "legacy": 0, "first_seq": None,
        "last_seq": None, "error": "", "broken_at": None,
    }
    segments = _segment_paths(path, backups)
    if not segments:
        report["error"] = "no audit file"
        return report
    expected_prev: str | None = None
    expected_seq: int | None = None
    started = False
    for segment in segments:
        try:
            text = segment.read_text("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            report.update(ok=False, error=f"cannot read {segment.name}: {exc}")
            return report
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                report.update(ok=False, error=f"unparseable record in {segment.name}",
                              broken_at=f"{segment.name}:{number}")
                return report
            has_chain = isinstance(record, dict) and "seq" in record and "hash" in record
            if not has_chain:
                if started:
                    report.update(
                        ok=False,
                        error="legacy record after chain start (file reordered?)",
                        broken_at=f"{segment.name}:{number}",
                    )
                    return report
                report["legacy"] += 1
                report["records"] += 1
                continue
            if not started:
                started = True
                expected_prev = record.get("prev_hash")
                expected_seq = int(record["seq"])
            if int(record["seq"]) != expected_seq:
                report.update(
                    ok=False,
                    error=f"sequence gap: expected {expected_seq}, got {record['seq']}",
                    broken_at=f"{segment.name}:{number}",
                )
                return report
            if record.get("prev_hash") != expected_prev:
                report.update(
                    ok=False,
                    error="prev_hash does not match the previous record",
                    broken_at=f"{segment.name}:{number}",
                )
                return report
            body = {k: v for k, v in record.items() if k != "hash"}
            if _record_hash(body) != record["hash"]:
                report.update(
                    ok=False,
                    error="record hash mismatch (content modified)",
                    broken_at=f"{segment.name}:{number}",
                )
                return report
            if report["first_seq"] is None:
                report["first_seq"] = int(record["seq"])
            report["last_seq"] = int(record["seq"])
            report["records"] += 1
            expected_prev = record["hash"]
            expected_seq = int(record["seq"]) + 1
    if not started:
        report["error"] = "no chained records found"
        report["ok"] = False
    return report


class AuditLogger:
    """Rotating, hash-chained JSONL logger. Thread-safe."""

    def __init__(self, path: Path | None = None, enabled: bool = True,
                 max_bytes: int = 10 * 1024 * 1024, backups: int = 3):
        from . import config
        self.path = path or config.audit_path()
        self.enabled = bool(enabled)
        self.max_bytes = max(1024, int(max_bytes))
        self.backups = max(0, int(backups))
        self._lock = threading.Lock()

    @classmethod
    def from_config(cls, cfg: dict) -> AuditLogger:
        audit = cfg.get("audit") or {}
        return cls(enabled=audit.get("enabled", True),
                   max_bytes=audit.get("max_bytes", 10 * 1024 * 1024),
                   backups=audit.get("backups", 3))

    def _acquire_file_lock(self):
        """Cross-process advisory lock; returns (fd, unlock) or (None, noop)."""
        if os.name != "posix":
            return None, (lambda: None)
        lock_path = self.path.with_name(self.path.name + ".lock")
        try:
            import fcntl

            fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except (OSError, ImportError):
            return None, (lambda: None)

        def unlock() -> None:
            try:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
            except (OSError, ImportError):
                pass
            try:
                os.close(fd)
            except OSError:
                pass

        return fd, unlock

    def event(self, event: str, **fields: Any) -> None:
        if not self.enabled:
            return
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "epoch": round(time.time(), 3),
            "pid": os.getpid(),
            "event": sanitize_for_log(str(event), 64),
        }
        record.update({sanitize_for_log(str(k), 48): _clean(v)
                       for k, v in fields.items()})
        with self._lock:
            try:
                _lock_fd, unlock = self._acquire_file_lock()
                try:
                    self._rotate()
                    seq, prev_hash = _tail_state(self.path, self.backups)
                    record["seq"] = seq + 1
                    record["prev_hash"] = prev_hash
                    record["hash"] = _record_hash(
                        {k: v for k, v in record.items() if k != "hash"}
                    )
                    line = json.dumps(record, ensure_ascii=False,
                                      separators=(",", ":"), default=str)
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(self.path,
                                 os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                    try:
                        if os.name == "posix":
                            os.fchmod(fd, 0o600)
                        os.write(fd, (line + "\n").encode("utf-8"))
                    finally:
                        os.close(fd)
                finally:
                    unlock()
            except OSError as exc:  # auditing must never break a tool call
                print(f"! audit write failed: {exc}", file=sys.stderr)

    # Convenience wrappers --------------------------------------------------
    def tool_call(self, tool: str, args: dict, status: str, duration_ms: int = 0,
                  request_id: str = "", actor: str = "", client: str = "",
                  error: str = "", **extra: Any) -> None:
        self.event(
            "tool_call", tool=tool, args=args, status=status,
            duration_ms=duration_ms, request_id=request_id, actor=actor,
            client=client, error=error, **extra,
        )

    def auth(self, status: str, method: str = "", client: str = "",
             request_id: str = "", path: str = "", actor: str = "",
             **extra: Any) -> None:
        self.event("auth", status=status, method=method, client=client,
                   request_id=request_id, actor=actor,
                   path=sanitize_for_log(path.split("?")[0], 200), **extra)

    def security(self, status: str, kind: str, **fields: Any) -> None:
        self.event("security", status=status, kind=kind, **fields)

    def config_change(self, change: str = "", **fields: Any) -> None:
        self.event("config", change=change, **fields)

    def verify(self) -> dict:
        return verify_chain(self.path, self.backups)

    # -- rotation -----------------------------------------------------------
    def _rotate(self) -> None:
        try:
            if not self.path.exists() or self.path.stat().st_size < self.max_bytes:
                return
        except OSError:
            return
        if self.backups == 0:
            try:
                self.path.unlink()
            except OSError:
                pass
            return
        for index in range(self.backups - 1, 0, -1):
            src = self.path.with_name(f"{self.path.name}.{index}")
            dst = self.path.with_name(f"{self.path.name}.{index + 1}")
            try:
                if src.exists():
                    os.replace(src, dst)
            except OSError:
                pass
        try:
            os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))
        except OSError:
            pass


class NullAudit(AuditLogger):
    """No-op logger used in unit tests and stdio mode when auditing is off."""

    def __init__(self):
        self.enabled = False
        self.path = Path(os.devnull)
        self._lock = threading.Lock()

    def event(self, event: str, **fields: Any) -> None:
        return
