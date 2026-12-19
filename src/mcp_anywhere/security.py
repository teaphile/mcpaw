"""Security primitives: path confinement, command policy, sanitisation.

Honest scope
------------
``run_command`` executes a shell as the user running the server. **No string
filter can turn a shell into a sandbox.** The denylist below is a speed bump
against accidents and copy-pasted catastrophes, not an access-control boundary.
Real confinement is provided by:

* ``allow_shell: false`` / the ``readonly`` profile,
* ``allowed_roots`` (for the file tools and the command working directory),
* ``command_policy.mode: allowlist`` (only enumerated commands may run),
* interactive approvals, scoped/expiring tokens, quotas and the audit log.

See ``docs/security.md`` for the full threat model and residual risks.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import os
import re
import shlex
import sys
from pathlib import Path

from . import config

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WIN_DEVICE_RE = re.compile(r"^(?:\\\\|[A-Za-z]:\\(?:\\|\?))", re.IGNORECASE)


def self_protected_paths() -> list[Path]:
    """Paths the file tools must never expose: our own credentials and state."""
    paths = [
        config.config_dir(), config.data_dir(), config.token_path(),
        config.tokens_path(), config.config_path(), config.state_path(),
        config.quota_path(), config.approvals_dir(),
    ]
    out = []
    for path in paths:
        try:
            out.append(path.resolve())
        except (OSError, RuntimeError):
            continue
    return out


def _within(path: Path, root: Path) -> bool:
    try:
        return path == root or root in path.parents
    except (ValueError, OSError):
        return False


def resolve_path(
    path: str,
    allowed_roots: list[str],
    must_exist: bool = False,
    denied_roots: list[str] | None = None,
    for_write: bool = False,
) -> Path:
    """Resolve *path* and enforce the jail and the self-protection denylist.

    Uses ``Path.resolve()`` so symlinks are collapsed **before** the check.
    ``for_write`` additionally rejects a write to the jail root itself when the
    root is a file and refuses Windows device paths.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    if "\x00" in path or len(path) > 8192:
        raise ValueError("path contains invalid characters or is too long")
    if _WIN_DEVICE_RE.match(path.strip()):
        raise PermissionError("Windows device/UNC paths are not allowed")

    expanded = Path(os.path.expandvars(path)).expanduser()
    try:
        resolved = expanded.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"cannot resolve path: {exc}") from exc

    for blocked in self_protected_paths():
        if _within(resolved, blocked) or resolved == blocked:
            raise PermissionError("refused: this path holds mcp-anywhere credentials or state")

    for raw in denied_roots or []:
        try:
            root = Path(os.path.expandvars(raw)).expanduser().resolve()
        except (OSError, RuntimeError):
            continue
        if _within(resolved, root):
            raise PermissionError(f"refused: path is in a denied root ({root})")

    roots: list[Path] = []
    for raw in allowed_roots or []:
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            roots.append(Path(os.path.expandvars(raw)).expanduser().resolve())
        except (OSError, RuntimeError):
            continue
    if roots and not any(_within(resolved, root) for root in roots):
        raise PermissionError(
            "path is outside allowed roots ("
            + ", ".join(str(root) for root in roots[:4])
            + ")"
        )

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"no such path: {resolved.name}")
    if for_write and resolved.exists() and resolved.is_dir():
        raise IsADirectoryError(f"{resolved.name} is a directory")
    return resolved


def _verify_fd(fd: int, expected: Path) -> None:
    """On Linux, confirm the opened inode is the path we validated (TOCTOU)."""
    if sys.platform.startswith("linux"):
        try:
            actual = Path(os.readlink(f"/proc/self/fd/{fd}")).resolve()
            if actual != expected.resolve() and not str(actual).endswith(" (deleted)"):
                raise PermissionError("path changed while opening (symlink race)")
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _walk_open(path: Path, final_flags: int, mode: int = 0o600) -> int:
    """Open *path* component-by-component with ``O_NOFOLLOW`` (POSIX).

    Each directory component is opened separately via ``dir_fd`` so a symlink
    swapped in after validation can never be followed: with one component per
    ``openat``, ``O_NOFOLLOW`` applies to every component, not just the last.
    Returns the final file descriptor (the caller owns it).
    """
    parts = path.parts
    if not parts or parts[0] != os.sep:
        raise OSError(22, "fd walk requires an absolute path")
    if len(parts) < 2:
        raise OSError(22, "cannot open the filesystem root as a file")
    cloexec = getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_PATH"):
        dir_flags = os.O_PATH | nofollow | cloexec
    else:
        dir_flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                     | nofollow | cloexec)
    fd = os.open(os.sep, dir_flags)
    try:
        for component in parts[1:-1]:
            nxt = os.open(component, dir_flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        target = os.open(parts[-1], final_flags | nofollow | cloexec, mode,
                         dir_fd=fd)
    except BaseException:
        os.close(fd)
        raise
    os.close(fd)
    return target


#: Errnos where the walk is unsupported or the platform's directory
#: permissions differ from a normal open; fall back to the classic
#: path open + Linux inode verification (never weaker than before).
_WALK_FALLBACK_ERRNOS = {errno.ENOSYS, errno.EACCES, errno.EOPNOTSUPP,
                         errno.ENOTSUP}


def _walk_or_plain_open(path: Path, final_flags: int, mode: int = 0o600) -> int:
    if os.name == "posix":
        try:
            return _walk_open(path, final_flags, mode)
        except (NotImplementedError, AttributeError):
            pass
        except OSError as exc:
            code = getattr(exc, "errno", None)
            # ELOOP: a component was a symlink. ENOTDIR with O_PATH means an
            # O_PATH fd to a symlink was used as a directory (or a directory
            # was swapped for a file): refuse, never fall back to following.
            if code in (errno.ELOOP, errno.ENOTDIR):
                raise PermissionError(
                    "refused: symlink or non-directory in path") from exc
            if code not in _WALK_FALLBACK_ERRNOS:
                raise
    flags = final_flags | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags, mode)
    except OSError as exc:
        if getattr(os, "O_NOFOLLOW", 0) and getattr(exc, "errno", None) == errno.ELOOP:
            raise PermissionError("refused: refusing to follow a symlink") from exc
        raise


def safe_open_read_fd(resolved: Path) -> int:
    """Return a validated fd for *resolved*, never following any symlink."""
    fd: int | None = None
    try:
        fd = _walk_or_plain_open(resolved, os.O_RDONLY)
        _verify_fd(fd, resolved)
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    return fd


def safe_read_bytes(resolved: Path, limit: int) -> tuple[bytes, int]:
    """Read at most *limit* bytes from a validated path; return (data, size)."""
    fd = safe_open_read_fd(resolved)
    try:
        stat = os.fstat(fd)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(limit + 1)
        return data[:limit], stat.st_size
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def safe_write_bytes(resolved: Path, data: bytes, append: bool) -> None:
    """Write atomically (replace) or append, resisting symlink/hardlink tricks."""
    import secrets as _secrets
    import tempfile

    resolved.parent.mkdir(parents=True, exist_ok=True)
    # The parent may have been swapped for a symlink after validation.
    try:
        parent_real = resolved.parent.resolve()
        if not parent_real.is_dir():
            raise PermissionError("parent directory is not a directory")
    except OSError as exc:
        raise PermissionError("cannot verify parent directory") from exc

    if append:
        fd: int | None = None
        try:
            fd = _walk_or_plain_open(
                resolved, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
            _verify_fd(fd, resolved)
            stat = os.fstat(fd)
            if stat.st_nlink > 1:
                raise PermissionError("refused to append to a hard-linked file")
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        return

    # Replace: create the temp file inside the validated parent, reached by
    # the component walk so a swapped parent directory cannot redirect it.
    tmp_name = f".mcpaw-{os.getpid()}-{_secrets.token_hex(8)}"
    tmp_path = str(parent_real / tmp_name)
    fd = None
    parent_fd = None
    try:
        if os.name == "posix":
            try:
                parent_fd = _walk_open(parent_real, os.O_RDONLY)
                fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                    0o600, dir_fd=parent_fd,
                )
            except (NotImplementedError, AttributeError):
                fd = None
            except OSError as exc:
                code = getattr(exc, "errno", None)
                if code == errno.ELOOP:
                    raise PermissionError(
                        "refused: refusing to follow a symlink") from exc
                if code not in _WALK_FALLBACK_ERRNOS:
                    raise
                fd = None
        if fd is None:
            fd, tmp_path = tempfile.mkstemp(prefix=".mcpaw-", dir=str(parent_real))
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        handle = os.fdopen(fd, "wb")
        fd = None  # ownership transferred to handle; it closes on exit
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, resolved)  # replaces a symlink itself, never target
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    finally:
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Command policy
# ---------------------------------------------------------------------------

_CATASTROPHIC: tuple[str, ...] = (
    r"\brm\s+(?:-[a-z]+\s+)*-[a-z]*[rf][a-z]*\s+/(?:\*+)?(?:\s|$|;|&|\|)",
    r"\brm\s+(?:-[a-z]+\s+)*--no-preserve-root\b",
    r"\brm\s+-[a-z]*[rf][a-z]*\s+(?:~|\$HOME|/home|/Users)(?:/\*?)?(?:\s|$|;|&|\|)",
    r"\bmkfs(?:\.\w+)?\b",
    r"\bdd\b[^\n;|]*\bof=/dev/(?:sd|nvme|disk|hd|vd|xvd|mmcblk)",
    r">\s*/dev/(?:sd|nvme|disk|hd|vd|xvd|mmcblk)",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;",
    r"\bchmod\s+-R\s+777\s+/(?:\s|$)",
    r"\b(?:curl|wget)\b[^\n;]*\|\s*(?:ba|z|k)?sh\b",
    r"\b(?:curl|wget)\b[^\n;]*\|\s*(?:python\w*|perl|ruby|node)\b",
    r"\b(?:shutdown|reboot|halt|poweroff)\b",
    r"\binit\s+0\b",
    r"\bformat\s+[a-z]:",
    r"\bdiskpart\b",
    r"\b(?:rd|del|erase)\s+/[sqf]+\s+[a-z]:\\",
    r"\bvssadmin\s+delete\s+shadows\b",
    r"\bbcdedit\s+/delete\b",
    r"\breg\s+delete\s+hklm\b",
    r"\bfind\s+/\s+-(?:delete|exec)\b",
    r"\bchown\s+-R\b[^\n;]*\s+/(?:\s|$)",
    r"\b(?:insmod|rmmod)\b",
    r"\bsystemctl\s+(?:disable|stop)\s+(?:ssh|sshd|firewalld|ufw)\b",
    r"\bufw\s+disable\b",
    r"\biptables\s+-F\b",
    r"\bntdsutil\b",
    r"\bshutil\.rmtree\s*\(\s*['\"]?/['\"]?\s*\)",
    r"\bbase64\s+(?:-d|--decode)\b[^\n;]*\|\s*(?:ba|z|k)?sh\b",
)
_CATASTROPHIC_RE = [re.compile(p, re.IGNORECASE) for p in _CATASTROPHIC]


def normalize_command(command: str) -> str:
    """Best-effort de-obfuscation for *matching only* (never for execution)."""
    text = command.lower()
    text = text.replace("\\\n", " ").replace("\n", " ; ").replace("\r", " ")
    text = text.replace("'", "").replace('"', "").replace("`", "")
    text = re.sub(r"\$\((.*?)\)", r" \1 ", text)
    text = text.replace("\\", "")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _shell_segments(command: str) -> list[str]:
    return [part.strip() for part in re.split(r"[;&|]+", command) if part.strip()]


def check_command(command: str, policy, cfg: dict | None = None) -> None:
    """Validate a command string.

    ``policy`` accepts the v1 boolean ``deny_dangerous`` for compatibility or a
    full config mapping. Raises :class:`ValueError` / :class:`PermissionError`.
    """
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    if "\x00" in command:
        raise ValueError("command contains a NUL byte")
    if len(command) > 100_000:
        raise ValueError("command is too long")
    if _CONTROL_RE.search(command):
        raise ValueError("command contains control characters")

    if isinstance(policy, bool):
        cfg = cfg or {"deny_dangerous": policy, "command_policy": {"mode": "off" if not policy else "denylist", "allow": [], "deny": []}}
    elif cfg is None:
        cfg = policy
    if not isinstance(cfg, dict):
        raise ValueError("invalid command policy")

    cp = cfg.get("command_policy") or {}
    mode = cp.get("mode", "denylist" if cfg.get("deny_dangerous", True) else "off")

    normalized = normalize_command(command)

    if cfg.get("deny_dangerous", True) and mode != "off":
        for pattern in _CATASTROPHIC_RE:
            if pattern.search(normalized):
                raise PermissionError("refused by the catastrophic-command denylist")

    for literal in cp.get("deny") or []:
        if literal and literal.lower() in normalized:
            raise PermissionError("refused by the configured command denylist")

    if mode == "allowlist":
        allowed = [str(a).strip().lower() for a in (cp.get("allow") or []) if str(a).strip()]
        for segment in _shell_segments(normalized):
            try:
                tokens = shlex.split(segment, posix=True)
            except ValueError:
                tokens = segment.split()
            if not tokens:
                continue
            head = " ".join(tokens[:2])
            if not any(head == a or head.startswith(a + " ") or
                       tokens[0] == a or normalized.strip() == a for a in allowed):
                raise PermissionError(
                    "refused by the command allowlist (allowed: "
                    + ", ".join(allowed[:8]) + ")"
                )


# ---------------------------------------------------------------------------
# Text / log safety
# ---------------------------------------------------------------------------

_SECRET_PATTERNS = [
    (re.compile(r"/t/[A-Za-z0-9_-]{16,}"), "/t/<redacted>"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer <redacted>"),
    (re.compile(r"(?i)(?:token|secret|password|passwd|api[_-]?key|authtoken)"
                r"\s*[=:]\s*['\"]?[^\s'\"&]{6,}"), "<secret>=<redacted>"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
     "<private-key-redacted>"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "sk-<redacted>"),
]


def redact(text: str) -> str:
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def sanitize_for_log(value, limit: int = 2000) -> str:
    """Strip control characters, redact secrets and cap length (anti log-forging)."""
    if not isinstance(value, str):
        value = repr(value)
    value = value.replace("\\", "\\\\")
    value = _CONTROL_RE.sub("", value)
    value = value.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    value = redact(value)
    if len(value) > limit:
        value = value[:limit] + f"...[truncated {len(value) - limit} chars]"
    return value


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def decode_text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return None if "\x00" in text else text


def to_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_public_url(url: str, allow_http_loopback: bool = True) -> str:
    """Reject anything that is not a plain, credential-free HTTP(S) base URL."""
    from urllib.parse import urlsplit

    if not isinstance(url, str) or not url or len(url) > 2048:
        raise ValueError("invalid tunnel URL")
    if _CONTROL_RE.search(url):
        raise ValueError("tunnel URL contains control characters")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("tunnel URL must be http(s) with a hostname")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("tunnel URL must not contain credentials, a query or a fragment")
    if parts.path not in ("", "/"):
        raise ValueError("tunnel URL must not contain a path")
    hostname = (parts.hostname or "").strip(".")
    if not hostname or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", hostname):
        raise ValueError("tunnel URL has an invalid hostname")
    if parts.scheme == "http" and not (allow_http_loopback and hostname in
                                       ("127.0.0.1", "localhost", "::1")):
        raise ValueError("plaintext HTTP is only allowed on loopback")
    try:
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise ValueError("invalid port")
    except ValueError as exc:
        raise ValueError("tunnel URL has an invalid port") from exc
    return f"{parts.scheme}://{hostname}" + (f":{parts.port}" if parts.port else "")
