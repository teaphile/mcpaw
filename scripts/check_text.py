#!/usr/bin/env python3
"""Enforce the repository's text, version and output-ownership policy.

Rules for every tracked text file:

* ASCII, except Devanagari script in the Hindi quick start, and except
  box-drawing characters (U+2500-U+257F) inside Markdown diagrams;
* no emoji, pictographs, variation selectors or decorative symbols;
* package version stays on the first public release line (1.x);
* the product wordmark is defined only in ``presentation.py`` and is never
  duplicated into the shell / PowerShell bootstrap installers.

Run locally with ``python scripts/check_text.py`` and in CI before tests.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
                   ".pyc", ".whl", ".gz", ".zip", ".tar"}
EMOJI_RANGES = (
    (0x1F000, 0x1FAFF),
    (0x2600, 0x27BF),
    (0x2B00, 0x2BFF),
    (0xFE00, 0xFE0F),
)
DEVANAGARI = (0x0900, 0x097F)
BOX_DRAWING = (0x2500, 0x257F)


def _is_emoji(codepoint: int) -> bool:
    return any(low <= codepoint <= high for low, high in EMOJI_RANGES)


def _allowed_non_ascii(codepoint: int, is_markdown: bool) -> bool:
    if DEVANAGARI[0] <= codepoint <= DEVANAGARI[1]:
        return True
    # Markdown diagrams may use box-drawing edges and connectors only.
    return is_markdown and BOX_DRAWING[0] <= codepoint <= BOX_DRAWING[1]


def _tracked_files() -> list[Path]:
    raw = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "-z"], text=False
    ).decode("utf-8")
    return [ROOT / name for name in raw.split("\0") if name]


def main() -> int:
    problems: list[str] = []
    try:
        files = _tracked_files()
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"text policy: cannot list tracked files: {exc}", file=sys.stderr)
        return 1

    for path in files:
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue
        try:
            text = path.read_text("utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        rel = path.relative_to(ROOT).as_posix()
        is_markdown = path.suffix.lower() == ".md"
        for number, line in enumerate(text.splitlines(), 1):
            for char in line:
                codepoint = ord(char)
                if codepoint <= 127 or _allowed_non_ascii(codepoint, is_markdown):
                    continue
                problems.append(
                    f"{rel}:{number}: non-ASCII character U+{codepoint:04X} {char!r}"
                )
                break
            if any(_is_emoji(ord(char)) for char in line):
                problems.append(f"{rel}:{number}: emoji or pictograph")
        if rel in ("install.sh", "install.ps1") and "#####" in text:
            problems.append(f"{rel}: bootstrap installer contains the wordmark")

    version_file = ROOT / "src" / "mcp_anywhere" / "_version.py"
    version_text = version_file.read_text("utf-8")
    if '__version__ = "1.0.0"' not in version_text:
        problems.append("_version.py: first public release must be 1.0.0")
    if (ROOT / "src" / "mcp_anywhere" / "presentation.py") not in files:
        problems.append("presentation.py: single wordmark owner is missing")

    if problems:
        print("text policy: FAILED", file=sys.stderr)
        for problem in problems[:100]:
            print(f"  {problem}", file=sys.stderr)
        if len(problems) > 100:
            print(f"  ... {len(problems) - 100} more", file=sys.stderr)
        return 1
    print("text policy: OK (ASCII + Devanagari + Markdown box drawing, "
          "no emoji, one wordmark owner, version 1.0.0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
