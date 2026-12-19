"""Static capability catalogue shared by policy, tokens and discovery.

This module has **no imports from the rest of the package**: it is the single
source of truth for tool metadata, exact scope names and the scope predicate.
Keeping it dependency-free lets the token store mint least-privilege scopes
without importing the policy engine (which would be circular).

Scope model
-----------
* Group scopes (``read``, ``write``, ``exec``) remain available for explicit
  operator use, but new primary tokens receive **exact tool names**.
* ``*`` is accepted for compatibility and explicit overrides only; it is never
  issued automatically. ``admin`` is no longer a valid scope.
* A scope equal to a tool name grants that tool and nothing else.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class ToolSpec:
    name: str
    group: str                 # read | write | exec | meta
    scope: str                 # required token scope
    description: str
    destructive: bool = False
    needs_shell: bool = False
    read_only_hint: bool = True
    open_world_hint: bool = False
    idempotent_hint: bool = False


TOOL_SPECS: dict[str, ToolSpec] = {
    "read_file": ToolSpec(
        "read_file", "read", "read",
        "Read a UTF-8 text file from this machine. Binary files are returned as "
        "base64. Use offset/max_bytes for large files.",
        read_only_hint=True, idempotent_hint=True),
    "list_dir": ToolSpec(
        "list_dir", "read", "read",
        "List a directory. Set recursive=true to walk it (dot-directories are skipped).",
        read_only_hint=True, idempotent_hint=True),
    "stat_path": ToolSpec(
        "stat_path", "read", "read",
        "Return size, type, timestamps and permissions for one path.",
        read_only_hint=True, idempotent_hint=True),
    "hash_file": ToolSpec(
        "hash_file", "read", "read",
        "Return the SHA-256 digest of a file (streamed, size-limited).",
        read_only_hint=True, idempotent_hint=True),
    "search_files": ToolSpec(
        "search_files", "read", "read",
        "Find files whose name matches a glob, or text files containing a literal "
        "string. Results and scanned bytes are capped.",
        read_only_hint=True, idempotent_hint=True),
    "server_info": ToolSpec(
        "server_info", "meta", "read",
        "Return this server's enabled tools, limits, profile and security posture. "
        "No secrets are included.",
        read_only_hint=True, idempotent_hint=True),
    "write_file": ToolSpec(
        "write_file", "write", "write",
        "Write UTF-8 content to a file. Creates parent directories. Set append=true "
        "to add to the end. Writes are atomic on replace.",
        destructive=True, read_only_hint=False),
    "replace_in_file": ToolSpec(
        "replace_in_file", "write", "write",
        "Replace occurrences of an exact string inside a UTF-8 text file.",
        destructive=True, read_only_hint=False),
    "delete_path": ToolSpec(
        "delete_path", "write", "write",
        "Delete a file or (with recursive=true) a directory tree. Disabled by "
        "default; enable explicitly with `mcp-anywhere access grant delete_path`.",
        destructive=True, read_only_hint=False, idempotent_hint=True),
    "copy_path": ToolSpec(
        "copy_path", "write", "write",
        "Copy a file to a new path inside the allowed roots.",
        destructive=True, read_only_hint=False),
    "move_path": ToolSpec(
        "move_path", "write", "write",
        "Move or rename a path inside the allowed roots.",
        destructive=True, read_only_hint=False),
    "run_command": ToolSpec(
        "run_command", "exec", "exec",
        "Run a shell command on this machine and return JSON with stdout, stderr, "
        "exit_code and duration. The shell runs as this user with a scrubbed "
        "environment; the timeout kills the whole process group. NOTE: a shell is "
        "not a sandbox - it can reach anything the user account can reach.",
        destructive=True, needs_shell=True, read_only_hint=False,
        open_world_hint=True),
    "run_argv": ToolSpec(
        "run_argv", "exec", "exec",
        "Run one program with structured arguments (NO shell interpretation, no "
        "globbing, no pipelines) under the configured execution backend: OS "
        "isolation via bubblewrap when available, otherwise the explicitly "
        "opt-in unisolated mode. Returns JSON with stdout, stderr, exit_code, "
        "backend and isolated. Prefer this over run_command.",
        destructive=True, needs_shell=True, read_only_hint=False,
        open_world_hint=True),
    "system_info": ToolSpec(
        "system_info", "meta", "read",
        "Return redacted host information (OS, CPU count, uptime). No hostnames, "
        "usernames, environment variables or network addresses.",
        read_only_hint=True, idempotent_hint=True),
}

ALL_TOOLS: tuple[str, ...] = tuple(TOOL_SPECS)
CORE_TOOLS: tuple[str, ...] = (
    "read_file", "write_file", "replace_in_file", "list_dir", "run_command",
)

GROUP_SCOPES: tuple[str, ...] = ("read", "write", "exec")
VALID_SCOPES: frozenset[str] = frozenset({"*", *GROUP_SCOPES, *ALL_TOOLS})


def scopes_for_tools(tools: Iterable[str]) -> list[str]:
    """Return exact tool-name scopes, never an omnibus wildcard."""
    return list(dict.fromkeys(name for name in tools if name in TOOL_SPECS))


def scope_allows(scopes: list[str] | tuple[str, ...], required: str,
                 tool: str = "") -> bool:
    """Does *scopes* grant the *required* capability for *tool*?"""
    if "*" in scopes or required in scopes:
        return True
    return bool(tool and tool in scopes)
