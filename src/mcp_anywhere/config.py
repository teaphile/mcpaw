"""Configuration: cross-platform paths, validated schema, profiles and state.

Design rules
------------
* ``DEFAULTS`` is a plain ``dict`` on purpose: the rest of the code (and the
  test-suite) treats config as a mapping, and a mapping is trivial to serialise.
* Everything that arrives from disk or the environment passes through
  :func:`validate_config` before it reaches a tool.  No tool ever trusts a raw
  value.  A malformed config is quarantined, never silently half-applied.
* Secret-bearing and state files are created atomically with ``0600`` in a
  ``0700`` directory, so there is no window in which another local user can
  read the token.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

APP_NAME = "mcp-anywhere"
SERVICE_NAME = "mcp-anywhere"
DISPLAY_NAME = "MCPANYWHERE"
SCHEMA_VERSION = 1

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

DEFAULTS: dict = {
    "schema_version": SCHEMA_VERSION,
    "host": "127.0.0.1",
    "port": 8000,
    # Safe first-install baseline: read-only, no shell, workspace restricted
    # to the home directory, writes/exec need human approval when enabled.
    # Wider capability is an explicit operator opt-in (`access profile ...`),
    # never a default.
    "profile": "readonly",
    "tunnel": {"provider": "none", "domain": "", "name": ""},
    # Filesystem jail for the *file* tools and the command working directory.
    # Empty means unrestricted. run_command is a shell and is NOT confined by
    # this list - see docs/security.md. Disable the shell to truly confine.
    "allowed_roots": ["~"],
    # Credential stores are denied by default even when the jail is off. The
    # app's own config/state directory is ALWAYS protected (see security.py).
    "denied_roots": ["~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.docker"],
    "deny_dangerous": True,
    "allow_shell": False,
    "read_only": True,
    "command_policy": {"mode": "denylist", "allow": [], "deny": []},
    # Destructive filesystem tools are opt-in at runtime via `access grant`.
    "tools": {"allow": [], "deny": ["delete_path", "copy_path", "move_path"]},
    "approvals": {
        "mode": "sensitive",  # off | sensitive | all
        "timeout": 120,
        "tools": [
            "write_file",
            "replace_in_file",
            "delete_path",
            "copy_path",
            "move_path",
            "run_command",
            "run_argv",
        ],
    },
    # Execution isolation for run_argv. "auto" selects bubblewrap on Linux
    # when installed and FAILS CLOSED elsewhere; unsafe backends need an
    # explicit allow_unsafe opt-in. run_command (legacy shell string) is
    # never isolated and stays behind allow_shell.
    "execution": {"backend": "auto", "allow_unsafe": False},
    "auth": {
        "allow_path_token": True,
        "allow_bearer": True,
        "min_token_length": 16,
        "max_failed_per_min": 30,
    },
    "max_read_bytes": 5 * 1024 * 1024,
    "max_write_bytes": 20 * 1024 * 1024,
    "max_output_chars": 200_000,
    "max_list_entries": 2000,
    "max_search_results": 200,
    "max_body_bytes": 4 * 1024 * 1024,
    "command_timeout": 60,
    "max_command_timeout": 600,
    "max_concurrent_commands": 2,
    "rate_limit_per_min": 240,
    "rate_limit_trust_proxy_headers": False,
    "rate_limit_trusted_hops": 1,
    "rate_limit_max_keys": 8192,
    "allowed_hosts": [],
    "allowed_origins": [],
    "health_public": False,
    "health_detail": False,
    "audit": {"enabled": True, "max_bytes": 10 * 1024 * 1024, "backups": 3},
    "quota": {"max_calls_per_hour": 0},  # 0 = unlimited
    "log_level": "warning",
}

TUNNEL_PROVIDERS = ("none", "quick", "cloudflare", "ngrok", "tailscale")
APPROVAL_MODES = ("off", "sensitive", "all")
COMMAND_POLICY_MODES = ("off", "denylist", "allowlist")
EXECUTION_BACKENDS = ("auto", "bwrap", "unsafe-direct")
LOG_LEVELS = ("critical", "error", "warning", "info", "debug")

#: Capability profiles. Applied **once**, at install / setup time, never on
#: every load, so a user's later manual changes are not overwritten.
PROFILES: dict[str, dict] = {
    "readonly": {
        "read_only": True,
        "allow_shell": False,
        "deny_dangerous": True,
        "tools": {"allow": ["read_file", "list_dir", "stat_path", "hash_file",
                            "search_files", "server_info"], "deny": []},
        "approvals": {"mode": "off", "timeout": 120, "tools": []},
        "command_policy": {"mode": "denylist", "allow": [], "deny": []},
    },
    "balanced": {
        "read_only": False,
        "allow_shell": True,
        "deny_dangerous": True,
        "tools": {"allow": [], "deny": ["delete_path", "copy_path", "move_path"]},
        "approvals": {"mode": "off", "timeout": 120, "tools": [
            "write_file", "replace_in_file", "delete_path", "copy_path",
            "move_path", "run_command"]},
        "command_policy": {"mode": "denylist", "allow": [], "deny": []},
    },
    "power": {
        "read_only": False,
        "allow_shell": True,
        "deny_dangerous": True,
        "tools": {"allow": [], "deny": []},
        "approvals": {"mode": "off", "timeout": 180, "tools": [
            "write_file", "replace_in_file", "delete_path", "copy_path",
            "move_path", "run_command"]},
        "command_policy": {"mode": "denylist", "allow": [], "deny": []},
    },
    "paranoid": {
        "read_only": False,
        "allow_shell": True,
        "deny_dangerous": True,
        "tools": {"allow": [], "deny": ["delete_path"]},
        "approvals": {"mode": "all", "timeout": 300, "tools": []},
        "command_policy": {"mode": "allowlist", "allow": ["git status", "git log",
                           "git diff", "ls", "pwd", "echo", "cat", "python --version"],
                           "deny": []},
        "rate_limit_per_min": 60,
        "quota": {"max_calls_per_hour": 500},
        "health_public": False,
    },
}

PROFILE_NOTES: dict[str, str] = {
    "readonly": "Read-only. No shell, no writes. Safest; good for search and inspection.",
    "balanced": "Explicit opt-in: read/write files + shell, destructive file tools off, no interactive approval.",
    "power": "Explicit opt-in: every tool enabled, no approval. Maximum capability, maximum trust in the agent.",
    "paranoid": "Every call needs a human click, commands restricted to an allowlist, tight quotas.",
}


class ConfigError(ValueError):
    """Raised when configuration is invalid. Message is safe to show a user."""


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------


def _platform_base(kind: str) -> Path:
    if sys.platform == "win32":
        if kind == "data":
            root = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
        else:
            root = os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        if kind == "data":
            root = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
        else:
            root = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(root) / APP_NAME


def _ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def data_dir() -> Path:
    return _ensure_private_dir(
        Path(os.environ.get("MCP_ANYWHERE_HOME") or _platform_base("data"))
    )


def config_dir() -> Path:
    return _ensure_private_dir(
        Path(os.environ.get("MCP_ANYWHERE_CONFIG_DIR") or _platform_base("config"))
    )


def logs_dir() -> Path:
    return _ensure_private_dir(data_dir() / "logs")


def approvals_dir() -> Path:
    return _ensure_private_dir(data_dir() / "approvals")


def state_path() -> Path:
    return data_dir() / "state.json"


def config_path() -> Path:
    return config_dir() / "config.json"


def token_path() -> Path:
    """Legacy plaintext primary-token file (kept for migration + compatibility)."""
    return config_dir() / "token"


def tokens_path() -> Path:
    return config_dir() / "tokens.json"


def audit_path() -> Path:
    return logs_dir() / "audit.log"


def quota_path() -> Path:
    return data_dir() / "quota.json"


def workspace_dir() -> Path:
    """Default sandbox-ish working directory created by the auto installer."""
    return Path.home() / "mcp-anywhere-workspace"


# ---------------------------------------------------------------------------
# Atomic private IO
# ---------------------------------------------------------------------------


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    """Write *text* atomically with restrictive permissions.

    A temporary file is created in the same directory with ``O_EXCL`` and the
    final mode is applied **before** any content is written, closing the race
    where a secret file is briefly world-readable.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            os.chmod(path, mode)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        raw = path.read_text("utf-8")
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("file too large")
        return json.loads(raw)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read {path.name}: {exc}") from exc


def _quarantine(path: Path) -> None:
    try:
        path.replace(path.with_suffix(path.suffix + ".invalid"))
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Merge / validate
# ---------------------------------------------------------------------------


def _merge(base: dict, extra: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _as_int(value, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ConfigError(f"{name} must be an integer between {low} and {high}")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{name} must be an integer between {low} and {high}") from exc
    if not low <= number <= high:
        raise ConfigError(f"{name} must be between {low} and {high} (got {number})")
    return number


def _as_bool(value, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.strip().lower() in ("1", "true", "yes", "on"):
            return True
        if value.strip().lower() in ("0", "false", "no", "off"):
            return False
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise ConfigError(f"{name} must be true/false")


def _as_str_list(value, name: str, max_items: int = 256) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [p for p in value.split(os.pathsep) if p]
    if not isinstance(value, (list, tuple)):
        raise ConfigError(f"{name} must be a list of strings")
    if len(value) > max_items:
        raise ConfigError(f"{name} has too many entries (max {max_items})")
    out = []
    for item in value:
        if not isinstance(item, str):
            raise ConfigError(f"{name} must contain only strings")
        item = item.strip()
        if not item or "\x00" in item or "\n" in item or "\r" in item:
            raise ConfigError(f"{name} contains an invalid entry")
        if len(item) > 4096:
            raise ConfigError(f"{name} contains an overlong entry")
        out.append(item)
    return out


def _as_enum(value, name: str, choices: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ConfigError(f"{name} must be one of: {', '.join(choices)}")
    return value


def _clean_hostname(value, name: str, allow_wildcard: bool = False) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be a hostname string")
    value = value.strip()
    if not value or any(c in value for c in "\r\n\x00/\\@ \t"):
        raise ConfigError(f"{name} is not a valid hostname")
    # A bracketed IPv6 literal is a legitimate Host header / allowlist entry:
    # [::1], [::1]:8000, [2001:db8::1]:*.  urlsplit() calls these hostnames.
    if value.startswith("["):
        host, separator, tail = value[1:].partition("]")
        if not separator:
            raise ConfigError(f"{name} is not a valid IPv6 host literal")
        try:
            ipaddress.IPv6Address(host)
        except ipaddress.AddressValueError as exc:
            raise ConfigError(f"{name} is not a valid IPv6 host literal") from exc
        if tail and not (tail == ":*" or re.fullmatch(r":\d{1,5}", tail)):
            raise ConfigError(f"{name} has an invalid IPv6 port pattern")
        if tail and not allow_wildcard:
            raise ConfigError(f"{name} may not contain a port pattern here")
        return value
    pattern = r"^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?::\*|\:\d{1,5})?$"
    if not allow_wildcard:
        pattern = r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$"
    if not re.match(pattern, value):
        raise ConfigError(f"{name} is not a valid hostname: {value!r}")
    return value


def _clean_origin(value, name: str) -> str:
    """Accept only a bare ``scheme://host[:port]`` browser origin."""
    if not isinstance(value, str):
        raise ConfigError(f"{name} must be an origin URL string")
    value = value.strip().rstrip("/")
    if not value or len(value) > 300 or any(c in value for c in "\r\n\x00 \t\\"):
        raise ConfigError(f"{name} is not a valid origin")
    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise ConfigError(f"{name} is not a valid origin") from exc
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConfigError(f"{name} must be an http(s) origin")
    if parts.username or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ConfigError(f"{name} must be a bare origin without a path or credentials")
    if not parts.hostname:
        raise ConfigError(f"{name} has no hostname")
    try:
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise ValueError("invalid port")
    except ValueError as exc:
        raise ConfigError(f"{name} has an invalid port") from exc
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def validate_config(raw: dict) -> dict:
    """Return a complete, type-checked, normalised config dict."""
    if not isinstance(raw, dict):
        raise ConfigError("config must be a JSON object")
    cfg = _merge(DEFAULTS, raw)

    cfg["schema_version"] = SCHEMA_VERSION
    if isinstance(cfg["host"], str) and cfg["host"].startswith("["):
        raise ConfigError("host must be an unbracketed IP address (e.g. ::1)")
    # Validation whitelist, not a bind call (B104 false positive).
    known_hosts = ("127.0.0.1", "0.0.0.0", "::1", "localhost")  # nosec
    cfg["host"] = _clean_hostname(cfg["host"], "host") if cfg["host"] not in (
        known_hosts
    ) else str(cfg["host"])
    cfg["port"] = _as_int(cfg["port"], "port", 1, 65535)
    cfg["profile"] = _as_enum(cfg["profile"], "profile", tuple(PROFILES) + ("custom",))

    tunnel = cfg["tunnel"]
    if not isinstance(tunnel, dict):
        raise ConfigError("tunnel must be an object")
    tunnel["provider"] = _as_enum(tunnel.get("provider", "none"), "tunnel.provider",
                                  TUNNEL_PROVIDERS)
    tunnel["domain"] = str(tunnel.get("domain") or "")
    if tunnel["domain"]:
        _clean_hostname(tunnel["domain"].removeprefix("https://").removeprefix("http://").rstrip("/"),
                        "tunnel.domain")
    tunnel["name"] = str(tunnel.get("name") or "")
    if tunnel["name"] and not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", tunnel["name"]):
        raise ConfigError("tunnel.name contains invalid characters")

    cfg["allowed_roots"] = _as_str_list(cfg["allowed_roots"], "allowed_roots")
    cfg["denied_roots"] = _as_str_list(cfg["denied_roots"], "denied_roots")
    cfg["deny_dangerous"] = _as_bool(cfg["deny_dangerous"], "deny_dangerous")
    cfg["allow_shell"] = _as_bool(cfg["allow_shell"], "allow_shell")
    cfg["read_only"] = _as_bool(cfg["read_only"], "read_only")
    if cfg["read_only"]:
        cfg["allow_shell"] = False

    cp = cfg["command_policy"]
    if not isinstance(cp, dict):
        raise ConfigError("command_policy must be an object")
    cp["mode"] = _as_enum(cp.get("mode", "denylist"), "command_policy.mode",
                         COMMAND_POLICY_MODES)
    cp["allow"] = _as_str_list(cp.get("allow", []), "command_policy.allow")
    cp["deny"] = _as_str_list(cp.get("deny", []), "command_policy.deny")

    ex = cfg["execution"]
    if not isinstance(ex, dict):
        raise ConfigError("execution must be an object")
    ex["backend"] = _as_enum(ex.get("backend", "auto"), "execution.backend",
                             EXECUTION_BACKENDS)
    ex["allow_unsafe"] = _as_bool(ex.get("allow_unsafe", False),
                                  "execution.allow_unsafe")

    tools = cfg["tools"]
    if not isinstance(tools, dict):
        raise ConfigError("tools must be an object")
    tools["allow"] = _as_str_list(tools.get("allow", []), "tools.allow")
    tools["deny"] = _as_str_list(tools.get("deny", []), "tools.deny")

    ap = cfg["approvals"]
    if not isinstance(ap, dict):
        raise ConfigError("approvals must be an object")
    ap["mode"] = _as_enum(ap.get("mode", "off"), "approvals.mode", APPROVAL_MODES)
    ap["timeout"] = _as_int(ap.get("timeout", 120), "approvals.timeout", 5, 3600)
    ap["tools"] = _as_str_list(ap.get("tools", []), "approvals.tools")

    auth = cfg["auth"]
    if not isinstance(auth, dict):
        raise ConfigError("auth must be an object")
    for key in ("allow_path_token", "allow_bearer"):
        auth[key] = _as_bool(auth.get(key, True), f"auth.{key}")
    if not auth["allow_path_token"] and not auth["allow_bearer"]:
        raise ConfigError("at least one of auth.allow_path_token / auth.allow_bearer must be enabled")
    auth["min_token_length"] = _as_int(auth.get("min_token_length", 16),
                                       "auth.min_token_length", 8, 256)
    auth["max_failed_per_min"] = _as_int(auth.get("max_failed_per_min", 30),
                                         "auth.max_failed_per_min", 1, 10000)

    for key, low, high in (
        ("max_read_bytes", 1, 512 * 1024 * 1024),
        ("max_write_bytes", 1, 512 * 1024 * 1024),
        ("max_output_chars", 100, 10_000_000),
        ("max_list_entries", 1, 100_000),
        ("max_search_results", 1, 10_000),
        ("max_body_bytes", 1024, 256 * 1024 * 1024),
        ("command_timeout", 1, 3600),
        ("max_command_timeout", 1, 86400),
        ("max_concurrent_commands", 1, 64),
        ("rate_limit_per_min", 1, 1_000_000),
        ("rate_limit_trusted_hops", 1, 10),
        ("rate_limit_max_keys", 64, 1_000_000),
    ):
        cfg[key] = _as_int(cfg[key], key, low, high)
    if cfg["max_command_timeout"] < cfg["command_timeout"]:
        cfg["max_command_timeout"] = cfg["command_timeout"]

    for key in ("rate_limit_trust_proxy_headers", "health_public", "health_detail"):
        cfg[key] = _as_bool(cfg[key], key)
    cfg["allowed_hosts"] = [
        _clean_hostname(v, "allowed_hosts", allow_wildcard=True)
        for v in _as_str_list(cfg["allowed_hosts"], "allowed_hosts")
    ]
    cfg["allowed_origins"] = [
        _clean_origin(v, "allowed_origins")
        for v in _as_str_list(cfg["allowed_origins"], "allowed_origins", 64)
    ]
    cfg["log_level"] = _as_enum(str(cfg["log_level"]).lower(), "log_level", LOG_LEVELS)

    audit = cfg["audit"]
    if not isinstance(audit, dict):
        raise ConfigError("audit must be an object")
    audit["enabled"] = _as_bool(audit.get("enabled", True), "audit.enabled")
    audit["max_bytes"] = _as_int(audit.get("max_bytes", 10 * 1024 * 1024),
                                 "audit.max_bytes", 64 * 1024, 1024 * 1024 * 1024)
    audit["backups"] = _as_int(audit.get("backups", 3), "audit.backups", 0, 20)

    quota = cfg["quota"]
    if not isinstance(quota, dict):
        raise ConfigError("quota must be an object")
    quota["max_calls_per_hour"] = _as_int(quota.get("max_calls_per_hour", 0),
                                         "quota.max_calls_per_hour", 0, 10_000_000)
    return cfg


def apply_profile(name: str, cfg: dict | None = None) -> dict:
    """Overlay a named profile onto a config, returning a new validated dict."""
    if name not in PROFILES:
        raise ConfigError(f"unknown profile: {name}")
    base = validate_config(cfg or {})
    out = _merge(base, PROFILES[name])
    out["profile"] = name
    return validate_config(out)


def profile_summary(name: str) -> str:
    return PROFILE_NOTES.get(name, "Custom configuration.")


# ---------------------------------------------------------------------------
# Environment overrides
# ---------------------------------------------------------------------------

_ENV_STR: dict[str, tuple[str, str]] = {
    "MCP_HOST": ("host", "str"),
    "MCP_PORT": ("port", "int"),
    "MCP_PROFILE": ("profile", "str"),
    "MCP_TUNNEL": ("tunnel.provider", "str"),
    "MCP_DOMAIN": ("tunnel.domain", "str"),
    "MCP_TUNNEL_NAME": ("tunnel.name", "str"),
    "MCP_ALLOWED_ROOTS": ("allowed_roots", "list"),
    "MCP_DENIED_ROOTS": ("denied_roots", "list"),
    "MCP_DENY_DANGEROUS": ("deny_dangerous", "bool"),
    "MCP_ALLOW_SHELL": ("allow_shell", "bool"),
    "MCP_READ_ONLY": ("read_only", "bool"),
    "MCP_APPROVALS": ("approvals.mode", "str"),
    "MCP_APPROVAL_TIMEOUT": ("approvals.timeout", "int"),
    "MCP_COMMAND_POLICY": ("command_policy.mode", "str"),
    "MCP_RATE_LIMIT": ("rate_limit_per_min", "int"),
    "MCP_TRUST_PROXY_HEADERS": ("rate_limit_trust_proxy_headers", "bool"),
    "MCP_MAX_BODY_BYTES": ("max_body_bytes", "int"),
    "MCP_LOG_LEVEL": ("log_level", "str"),
    "MCP_HEALTH_PUBLIC": ("health_public", "bool"),
}


def _set_dotted(cfg: dict, dotted: str, value) -> None:
    parts = dotted.split(".")
    node = cfg
    for part in parts[:-1]:
        child = node.get(part)
        if not isinstance(child, dict):
            child = {}
            node[part] = child
        node = child
    node[parts[-1]] = value


def _env_overrides(environ: dict[str, str]) -> dict:
    out: dict = {}
    for env_name, (key, kind) in _ENV_STR.items():
        if env_name not in environ or environ[env_name] == "":
            continue
        raw = environ[env_name]
        try:
            if kind == "int":
                value = int(raw)
            elif kind == "bool":
                value = _as_bool(raw, env_name)
            elif kind == "list":
                value = [p for p in raw.split(os.pathsep) if p]
            else:
                value = raw
        except (ValueError, ConfigError) as exc:
            raise ConfigError(f"invalid environment variable {env_name}: {exc}") from exc
        _set_dotted(out, key, value)
    return out


# ---------------------------------------------------------------------------
# Public load/save
# ---------------------------------------------------------------------------


def load_config(strict: bool = True, environ: dict[str, str] | None = None) -> dict:
    """Load, merge and validate config. A corrupt file is quarantined + backed up."""
    cfg = copy.deepcopy(DEFAULTS)
    path = config_path()
    if path.exists():
        try:
            raw = json.loads(path.read_text("utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("config root is not an object")
            cfg = _merge(cfg, raw)
        except (OSError, ValueError) as exc:
            if strict:
                _quarantine(path)
                print(f"! {path} was unreadable ({exc}); moved to .invalid, using defaults",
                      file=sys.stderr)
            else:
                cfg = copy.deepcopy(DEFAULTS)
    try:
        cfg = _merge(cfg, _env_overrides(environ if environ is not None else os.environ))
        return validate_config(cfg)
    except ConfigError:
        if strict:
            raise
        return validate_config(copy.deepcopy(DEFAULTS))


def save_config(cfg: dict) -> None:
    clean = validate_config(cfg)
    atomic_write_text(config_path(), json.dumps(clean, indent=2, sort_keys=True) + "\n")


def update_config(mutator, mark_custom: bool = True) -> dict:
    """Read-modify-write helper used by ``mcp-anywhere access`` / ``config set``."""
    cfg = load_config()
    mutator(cfg)
    if mark_custom:
        cfg["profile"] = "custom"
    save_config(cfg)
    return cfg


def read_state() -> dict:
    path = state_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(state: dict) -> None:
    payload = dict(state)
    payload["schema_version"] = SCHEMA_VERSION
    payload["updated"] = __import__("time").time()
    atomic_write_text(state_path(), json.dumps(payload, indent=2, sort_keys=True) + "\n")


def default_allowed_hosts(cfg: dict) -> list[str]:
    """Host patterns that are always legitimate for a locally-bound server."""
    hosts = ["127.0.0.1", "localhost", "[::1]"]
    hosts += [f"{h}:*" for h in ("127.0.0.1", "localhost", "[::1]")]
    hosts += [f"127.0.0.1:{cfg['port']}", f"localhost:{cfg['port']}",
              f"[::1]:{cfg['port']}"]
    domain = cfg["tunnel"]["domain"]
    if domain:
        hosts.append(domain.removeprefix("https://").removeprefix("http://").rstrip("/"))
    provider = cfg["tunnel"]["provider"]
    if provider == "quick":
        hosts.append("*.trycloudflare.com")
    elif provider == "ngrok":
        hosts += ["*.ngrok-free.app", "*.ngrok.io", "*.ngrok.app"]
    elif provider == "tailscale":
        hosts.append("*.ts.net")
    hosts += list(cfg["allowed_hosts"])
    # de-duplicate, preserve order
    return list(dict.fromkeys(hosts))
