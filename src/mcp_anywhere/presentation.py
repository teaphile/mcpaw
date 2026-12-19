"""Deterministic, ASCII-only terminal presentation for MCPANYWHERE.

Output contract
---------------
The shell / PowerShell bootstrap installers **never** render the wordmark.
They emit compact ``[BOOTSTRAP]`` progress lines only. The Python CLI is the
single owner of branded output: it prints one framed wordmark per ``install``,
``setup`` or ``banner`` invocation, followed by labelled sections. This fixes
the duplicate banner seen when both layers tried to introduce the product.

Everything here is ASCII, honours ``NO_COLOR`` and degrades to plain text when
stdout is redirected, in CI logs, or on legacy Windows consoles.
"""

from __future__ import annotations

import os
import sys
from typing import TextIO

from ._version import __version__

WIDTH = 72
INNER = WIDTH - 4  # visible characters between "|  " and "  |"

BANNER_LINES: tuple[str, ...] = (
    "#   # ##### ####   ###  #   # #   # #   # #   # ##### ####  #####",
    "## ## #     #   # #   # ##  #  # #  #   # #   # #     #   # #    ",
    "# # # #     ####  ##### # # #   #   # # # ##### ####  ####  #### ",
    "#   # #     #     #   # #  ##   #   ## ## #   # #     #  #  #    ",
    "#   # ##### #     #   # #   #   #   #   # #   # ##### #   # #####",
)

TAGLINE = "SECURE MCP FOR YOUR MACHINE"
RELEASE = "FIRST PUBLIC RELEASE"
GRADIENT = ((86, 204, 242), (94, 160, 255), (140, 122, 255),
            (186, 104, 240), (236, 110, 190))

STATUS_LABELS = {
    "ok": "[ OK ]",
    "info": "[INFO]",
    "warn": "[WARN]",
    "fail": "[FAIL]",
}


def _enable_windows_vt() -> None:  # pragma: no cover - platform specific
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:  # best effort: an old console simply stays monochrome
        return


def supports_color() -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("MCP_NO_COLOR"):
        return False
    if os.environ.get("TERM", "").lower() in ("dumb", ""):
        return False
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        _enable_windows_vt()
        return True  # modern conhost / Windows Terminal support VT sequences
    return True


def _fit(text: str) -> str:
    return text[:INNER].ljust(INNER)


def _row(text: str = "") -> str:
    return "|  " + _fit(text) + "  |"


def _paint(line: str, index: int) -> str:
    red, green, blue = GRADIENT[min(index, len(GRADIENT) - 1)]
    return f"\033[1;38;2;{red};{green};{blue}m{line}\033[0m"


def render(version: str = "", *, color: bool | None = None,
           subtitle: str = TAGLINE, phase: str = "") -> str:
    """Return the framed wordmark as a string (no trailing newline)."""
    use_color = supports_color() if color is None else bool(color)
    lines = ["+" + "-" * WIDTH + "+", _row()]
    for index, line in enumerate(BANNER_LINES):
        shown = _paint(line, index) if use_color else line
        lines.append("|  " + shown + " " * (INNER - len(line)) + "  |")
    lines.append(_row())
    meta = subtitle
    if version:
        meta += f"  |  v{version}"
    lines.append(_row(meta))
    if phase:
        lines.append(_row(f"PHASE: {phase}"))
    lines.append("+" + "-" * WIDTH + "+")
    return "\n".join(lines)


def print_banner(version: str = "", *, stream: TextIO | None = None,
                 color: bool | None = None, phase: str = "") -> None:
    """Print the one wordmark, then a blank line for the first section."""
    out = stream or sys.stdout
    print(render(version, color=color, phase=phase), file=out)
    print("", file=out)


def rule(width: int = WIDTH, char: str = "-") -> str:
    return char * max(1, width)


def compact_header(title: str, version: str = __version__,
                   *, stream: TextIO | None = None) -> None:
    """A small, non-branded header for status/doctor/log commands."""
    out = stream or sys.stdout
    print(f"MCPANYWHERE / {title.upper()} | v{version} | {sys.platform}", file=out)
    print("  " + rule(WIDTH - 2), file=out)


def section(title: str, *, stream: TextIO | None = None) -> None:
    out = stream or sys.stdout
    print("", file=out)
    print(f"  {title}", file=out)
    print("  " + rule(WIDTH - 2), file=out)


def kv(label: str, value: object, *, indent: int = 4, label_width: int = 18,
       stream: TextIO | None = None) -> None:
    out = stream or sys.stdout
    print(" " * indent + f"{label:<{label_width}} {value}", file=out)


def format_status(kind: str) -> str:
    return STATUS_LABELS.get(kind, "[INFO]")


def status(kind: str, message: str, *, stream: TextIO | None = None) -> None:
    print(f"  {format_status(kind)} {message}", file=stream or sys.stdout)


def step(index: int, total: int, message: str, *,
         stream: TextIO | None = None) -> None:
    print(f"  [{index}/{total}] {message}", file=stream or sys.stdout)


def callout(title: str, lines: list[str] | tuple[str, ...], *,
            kind: str = "warn", stream: TextIO | None = None) -> None:
    out = stream or sys.stdout
    print("", file=out)
    print(f"  {format_status(kind)} {title}", file=out)
    for line in lines:
        print(f"         {line}", file=out)


def note(message: str, *, stream: TextIO | None = None) -> None:
    print(f"         {message}", file=stream or sys.stdout)
