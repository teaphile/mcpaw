"""Self-checks with a machine-readable mode (``doctor --json``)."""

from __future__ import annotations

import importlib.metadata as metadata
import json
import os
import shutil
import sys
import urllib.request
from dataclasses import asdict, dataclass

from . import config, execution, presentation, service
from ._version import __version__
from .capabilities import scopes_for_tools
from .policy import Policy
from .security import validate_public_url

OK, WARN, FAIL = "ok", "warn", "fail"


@dataclass
class Check:
    label: str
    status: str
    detail: str = ""
    hint: str = ""


def _mode(path) -> int | None:
    if os.name != "posix":
        return None
    try:
        return path.stat().st_mode & 0o777
    except OSError:
        return None


def run_checks(cfg: dict, store, state: dict, port_busy, alive) -> list[Check]:
    checks: list[Check] = []

    def add(label: str, ok, detail: str = "", hint: str = "",
            warn_only: bool = False) -> None:
        checks.append(Check(label, OK if ok else (WARN if warn_only else FAIL),
                            detail, hint if not ok else ""))

    add("Python >= 3.10", sys.version_info >= (3, 10),
        f"{sys.version.split()[0]} at {sys.executable}")
    add("config is valid", True, str(config.config_path()))
    for name in ("mcp", "uvicorn", "starlette"):
        try:
            version = metadata.version(name)
            add(f"dependency {name}", True, version)
        except metadata.PackageNotFoundError:
            add(f"dependency {name}", False, "not installed", "re-run the installer")

    token_path = config.tokens_path()
    add("token registry present", token_path.exists(), str(token_path))
    token = store.primary_value()
    add("primary token length >= 32", len(token) >= 32, f"{len(token)} chars")
    mode = _mode(token_path)
    if mode is not None:
        add("token registry 0600", mode == 0o600, oct(mode),
            "chmod 600 " + str(token_path))
    mode = _mode(config.config_dir())
    if mode is not None:
        add("config dir 0700", mode == 0o700, oct(mode),
            "chmod 700 " + str(config.config_dir()))
    mode = _mode(config.audit_path())
    if mode is not None and config.audit_path().exists():
        add("audit log 0600", mode == 0o600, oct(mode))

    add("binds loopback only", cfg["host"] in ("127.0.0.1", "localhost", "::1"),
        cfg["host"], "use host=127.0.0.1 unless you intentionally need LAN",
        warn_only=True)
    add("port is listening", port_busy(cfg["host"], cfg["port"]),
        f"{cfg['host']}:{cfg['port']}", "mcp-anywhere up", warn_only=True)
    pid = state.get("pid")
    add("state pid alive", bool(pid) and alive(int(pid)), str(pid or "-"),
        "mcp-anywhere up", warn_only=True)

    svc = service.status()
    add("service installed", svc["installed"], svc["detail"],
        "mcp-anywhere install", warn_only=True)
    add("service active", svc["active"], svc["manager"],
        "mcp-anywhere restart", warn_only=True)

    provider = cfg["tunnel"]["provider"]
    if provider in ("quick", "cloudflare"):
        binary = shutil.which("cloudflared") or (
            config.data_dir() / "bin" / f"cloudflared{'.exe' if os.name == 'nt' else ''}")
        add("cloudflared available", bool(binary), str(binary))
    elif provider == "ngrok":
        binary = shutil.which("ngrok") or (
            config.data_dir() / "bin" / f"ngrok{'.exe' if os.name == 'nt' else ''}")
        add("ngrok available", bool(binary), str(binary))
    elif provider == "tailscale":
        add("tailscale available", bool(shutil.which("tailscale")), "tailscale")

    url = state.get("url") or ""
    if url:
        try:
            clean = validate_public_url(url)
            add("public URL well-formed", True, clean)
            add("public URL uses HTTPS", clean.startswith("https://"),
                clean, "use a TLS-terminating tunnel", warn_only=True)
        except ValueError as exc:
            add("public URL well-formed", False, str(exc))
        try:
            clean_url = validate_public_url(url)
            # With health_public=false the health route sits behind the token
            # prefix. Keep the token out of the printed detail.
            health_path = "/health" if cfg["health_public"] else f"/t/{token}/health"
            # The URL was checked above: scheme is http/https, no credentials,
            # no path/query and a valid hostname (SSRF surface is the state
            # file, which only this user can write).
            with urllib.request.urlopen(f"{clean_url}{health_path}", timeout=6) as response:  # nosec B310
                add("authenticated /health reachable", response.status == 200,
                    f"HTTP {response.status}", warn_only=True)
        except Exception as exc:
            add("authenticated /health reachable", False, str(exc)[:120],
                "check the tunnel logs", warn_only=True)
    else:
        add("public URL known", False, "no URL in state",
            "mcp-anywhere up", warn_only=True)

    add("auth requires a token", cfg["auth"]["allow_path_token"]
        or cfg["auth"]["allow_bearer"], "token in path / bearer")
    add("DNS-rebinding host guard", True,
        f"{len(config.default_allowed_hosts(cfg))} allowed host patterns")
    add("body size limit", cfg["max_body_bytes"] <= 64 * 1024 * 1024,
        f"{cfg['max_body_bytes']} bytes")
    add("rate limit enabled", cfg["rate_limit_per_min"] > 0,
        f"{cfg['rate_limit_per_min']}/min")
    add("proxy headers trusted", not cfg["rate_limit_trust_proxy_headers"],
        "off" if not cfg["rate_limit_trust_proxy_headers"] else "ON",
        "only enable behind a trusted local tunnel", warn_only=True)
    add("audit enabled", bool(cfg["audit"]["enabled"]), "JSONL + rotation",
        "enable audit logging", warn_only=True)
    add("path jail configured", bool(cfg["allowed_roots"]),
        ", ".join(cfg["allowed_roots"][:3]) or "UNRESTRICTED",
        "mcp-anywhere access root add <dir>", warn_only=True)
    add("shell confined", not cfg["allow_shell"],
        "shell enabled (run_command bypasses the path jail)"
        if cfg["allow_shell"] else "shell disabled",
        "mcp-anywhere access shell off", warn_only=True)
    execution_cfg = cfg.get("execution") or {}
    if cfg["allow_shell"]:
        backend = str(execution_cfg.get("backend", "auto"))
        if backend == "unsafe-direct":
            opted = bool(execution_cfg.get("allow_unsafe"))
            add("execution backend", opted,
                "unsafe-direct (explicit opt-in, NO OS isolation)"
                if opted else "unsafe-direct without allow_unsafe "
                "(commands will refuse to run)",
                "set execution.allow_unsafe=true or use execution.backend=auto "
                "with bubblewrap", warn_only=True)
        else:
            usable = execution.bwrap_usable()
            state = "usable" if usable else "UNAVAILABLE (commands fail closed)"
            add("execution backend", usable, f"{backend}, bubblewrap {state}",
                "install bubblewrap (bwrap), or opt into "
                "execution.backend=unsafe-direct with allow_unsafe",
                warn_only=True)
    add("destructive calls approved by a human", cfg["approvals"]["mode"] != "off",
        cfg["approvals"]["mode"], "mcp-anywhere access approvals sensitive",
        warn_only=True)
    add("command policy active", cfg["command_policy"]["mode"] != "off",
        cfg["command_policy"]["mode"],
        "mcp-anywhere access policy denylist", warn_only=True)
    add("unauthenticated /health hidden", not cfg["health_public"],
        "public" if cfg["health_public"] else "token required",
        "mcp-anywhere config set health_public false", warn_only=True)
    records = store.list()
    active = [r for r in records if r.active]
    wildcard = [r.id for r in active if "*" in r.scopes]
    add("no wildcard token scopes", not wildcard,
        ", ".join(wildcard) if wildcard else "exact tool scopes",
        "mcp-anywhere token --sync-scopes", warn_only=True)
    primary = next((r for r in active if r.primary), None)
    expected = set(scopes_for_tools(Policy(cfg).enabled_tools(["*"])))
    if primary is not None:
        stale = set(primary.scopes) != expected
        add("primary token scopes match policy", not stale,
            "in sync" if not stale else "stale scopes",
            "mcp-anywhere token --sync-scopes", warn_only=True)

    try:
        free = shutil.disk_usage(config.data_dir()).free / 1e9
        add("disk free > 100 MB", free > 0.1, f"{free:.1f} GB")
    except OSError as exc:
        add("disk free > 100 MB", False, str(exc))
    return checks


def format_checks(checks: list[Check], version: str = __version__) -> str:
    marks = {OK: "ok", WARN: "warn", FAIL: "fail"}
    lines = [f"MCPANYWHERE / DIAGNOSTICS | v{version} | {sys.platform} | "
             f"python {sys.version.split()[0]}",
             "  " + presentation.rule(70)]
    for check in checks:
        line = f"  {presentation.format_status(marks[check.status])}  {check.label}"
        if check.detail:
            line += f" - {check.detail}"
        lines.append(line)
        if check.hint:
            lines.append(f"          hint: {check.hint}")
    counts = {s: sum(1 for c in checks if c.status == s)
              for s in (OK, WARN, FAIL)}
    lines += ["  " + presentation.rule(70),
              f"  {counts[OK]} ok | {counts[WARN]} warnings | "
              f"{counts[FAIL]} failures"]
    return "\n".join(lines)


def to_json(checks: list[Check]) -> str:
    return json.dumps({"checks": [asdict(c) for c in checks],
                       "failures": sum(c.status == FAIL for c in checks),
                       "warnings": sum(c.status == WARN for c in checks)},
                      indent=2)
