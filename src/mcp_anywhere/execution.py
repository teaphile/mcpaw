"""Execution backends for structured argv and legacy shell commands.

Isolation claims (honest)
-------------------------
* ``bwrap`` (Linux, bubblewrap installed): child runs in fresh user, mount,
  PID, IPC, UTS and network namespaces with ``/`` read-only, the configured
  allowed roots bound read-write, denied roots shadowed with tmpfs, ``/tmp``
  as a private tmpfs and ``--die-with-parent``. This is a real OS sandbox for
  filesystem and network reach - subject to bubblewrap and kernel behaviour.
* ``unsafe-direct``: the process runs as the server user with **no OS
  isolation whatsoever**. It exists for compatibility and requires the
  explicit ``execution.allow_unsafe`` opt-in. It is NOT a sandbox.
* ``auto``: picks ``bwrap`` when it is available and usable, otherwise **fails
  closed**. There is no silent downgrade to an unisolated process.
* ``run_command``'s arbitrary shell string is legacy: under ``bwrap`` it is
  wrapped with ``sh -c`` inside the sandbox; under ``unsafe-direct`` it runs
  unisolated and its JSON result reports ``isolated: false``.

Windows Job Objects / AppContainer and macOS Seatbelt backends are not
implemented; on those platforms ``auto`` fails closed unless the operator
explicitly selects ``unsafe-direct`` (see COMPATIBILITY.md).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ExecutionUnavailable(RuntimeError):
    """The selected backend cannot be provided safely on this machine."""


@dataclass
class ExecutionPlan:
    """A fully-resolved execution: command argv + whether a shell is used."""

    argv: list[str]
    shell: bool
    backend: str  # bwrap | unsafe-direct

    @property
    def isolated(self) -> bool:
        return self.backend == "bwrap"


_BWRAP_PROBE: bool | None = None


def bwrap_path() -> str | None:
    return shutil.which("bwrap")


def bwrap_usable() -> bool:
    """Can bubblewrap actually create a sandbox here? (cached probe)"""
    global _BWRAP_PROBE
    if _BWRAP_PROBE is not None:
        return _BWRAP_PROBE
    path = bwrap_path()
    if not path or not sys.platform.startswith("linux"):
        _BWRAP_PROBE = False
        return False
    try:
        probe = subprocess.run(
            [path, "--ro-bind", "/", "/", "--unshare-all", "--new-session",
             "--die-with-parent", "--", "true"],
            capture_output=True, timeout=10,
        )
        _BWRAP_PROBE = probe.returncode == 0
    except (OSError, subprocess.SubprocessError):
        _BWRAP_PROBE = False
    return _BWRAP_PROBE


def resolve_backend(requested: str, cfg: dict) -> str:
    """Resolve a backend name to ``bwrap`` or ``unsafe-direct``.

    Raises :class:`ExecutionUnavailable` instead of silently downgrading.
    """
    requested = (requested or "auto").strip() or "auto"
    execution = cfg.get("execution") or {}
    allow_unsafe = bool(execution.get("allow_unsafe", False))
    if requested == "auto":
        if bwrap_usable():
            return "bwrap"
        raise ExecutionUnavailable(
            "execution backend 'auto' needs bubblewrap (bwrap) on Linux, which "
            "is not available on this machine; install bubblewrap, or opt in "
            "explicitly with execution.backend=unsafe-direct "
            "(execution.allow_unsafe=true) - that mode has NO OS isolation"
        )
    if requested == "bwrap":
        if bwrap_usable():
            return "bwrap"
        raise ExecutionUnavailable(
            "execution backend 'bwrap' was requested but bubblewrap is not "
            "usable on this machine (Linux + unprivileged user namespaces "
            "required)"
        )
    if requested == "unsafe-direct":
        if not allow_unsafe:
            raise ExecutionUnavailable(
                "execution backend 'unsafe-direct' runs with NO OS isolation "
                "and requires the explicit opt-in execution.allow_unsafe=true"
            )
        return "unsafe-direct"
    raise ExecutionUnavailable(f"unknown execution backend: {requested!r}")


def _bwrap_prefix(cwd: Path, writable_roots: list[str],
                  denied_roots: list[str]) -> list[str]:
    cmd: list[str] = [
        "bwrap",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",  # nosec B108 - intentional private tmpfs mount
        "--unshare-all",
        "--new-session",
        "--die-with-parent",
        "--chdir", str(cwd),
    ]
    for raw in writable_roots:
        root = Path(os.path.expandvars(str(raw))).expanduser()
        try:
            root = root.resolve()
        except (OSError, RuntimeError):
            continue
        if root.is_dir():
            cmd += ["--bind", str(root), str(root)]
    # Shadow denied roots AFTER the writable binds so they stay hidden even
    # when they live inside an allowed root (e.g. ~/.ssh under ~).
    for raw in denied_roots:
        root = Path(os.path.expandvars(str(raw))).expanduser()
        try:
            root = root.resolve()
        except (OSError, RuntimeError):
            continue
        if root.is_dir():
            cmd += ["--tmpfs", str(root)]
    return cmd


def plan_command(command: str, cfg: dict, cwd: Path,
                 writable_roots: list[str], denied_roots: list[str],
                 requested: str = "") -> ExecutionPlan:
    """Plan a legacy shell command under the selected backend."""
    backend = resolve_backend(requested or cfg.get("execution", {}).get(
        "backend", "auto"), cfg)
    if backend == "bwrap":
        shell = shutil.which("sh") or "/bin/sh"
        return ExecutionPlan(
            argv=_bwrap_prefix(cwd, writable_roots, denied_roots)
                 + ["--", shell, "-c", command],
            shell=False, backend=backend)
    return ExecutionPlan(argv=[command], shell=True, backend=backend)  # nosec B604 - the Popen(shell=True) call site is in tools.py


def plan_argv(argv: list[str], cfg: dict, cwd: Path,
              writable_roots: list[str], denied_roots: list[str],
              requested: str = "") -> ExecutionPlan:
    """Plan a structured argv under the selected backend. Never uses a shell
    for the unsafe path either - arguments are passed through verbatim."""
    backend = resolve_backend(requested or cfg.get("execution", {}).get(
        "backend", "auto"), cfg)
    if backend == "bwrap":
        return ExecutionPlan(
            argv=_bwrap_prefix(cwd, writable_roots, denied_roots)
                 + ["--", *argv],
            shell=False, backend=backend)
    return ExecutionPlan(argv=list(argv), shell=False, backend=backend)


def validate_argv(argv: Any, cfg: dict) -> list[str]:
    """Validate a structured argv before any planning or execution."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("argv must be a non-empty list of strings")
    if len(argv) > 64:
        raise ValueError("argv accepts at most 64 elements")
    out: list[str] = []
    for index, item in enumerate(argv):
        if not isinstance(item, str) or not item:
            raise ValueError(f"argv[{index}] must be a non-empty string")
        if len(item) > 4096:
            raise ValueError(f"argv[{index}] is too long")
        if "\x00" in item:
            raise ValueError(f"argv[{index}] contains a NUL byte")
        if any(ord(ch) < 32 and ch not in "\t" for ch in item):
            raise ValueError(f"argv[{index}] contains control characters")
        out.append(item)
    return out
