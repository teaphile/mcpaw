"""Keep the agent running across logins and reboots, per-user and without root.

    Linux    systemd --user unit (+ ``loginctl enable-linger``), cron @reboot fallback
    macOS    LaunchAgent with KeepAlive
    Windows  Scheduled Task at logon

Everything lives outside the OS package manager, so ``apt autoremove``,
``brew cleanup`` or Disk Cleanup never touch it. All generated files are
written from validated, escaped values: a path or environment variable can
never inject extra systemd directives, cron lines or plist keys.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from . import config

IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

MANAGED_MARKER = "# managed-by-mcp-anywhere-v1"
# Units written by the unpublished development snapshot must remain removable
# after the first public release was renumbered to 1.0.0.
LEGACY_MARKERS = ("# managed-by-mcp-anywhere-v2",)
MANAGED_MARKERS = (MANAGED_MARKER, *LEGACY_MARKERS)
TASK_NAME = "mcp-anywhere"
LAUNCHD_LABEL = "com.mcpanywhere.agent"


class ServiceError(RuntimeError):
    pass


def _python() -> str:
    return sys.executable


def _unit_cmd() -> list[str]:
    return [_python(), "-m", "mcp_anywhere", "up", "--foreground"]


def _run(cmd: list[str], check: bool = False, input_text: str | None = None,
         timeout: int = 60) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", timeout=timeout, check=check,
                              input=input_text)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ServiceError(f"cannot run {cmd[0]}: {exc}") from exc


def shutil_which(name: str) -> str | None:
    import shutil
    return shutil.which(name)


def _safe_repo_url(value: str) -> str:
    value = (value or "").strip()
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", value):
        return f"https://github.com/{value}"
    return "https://github.com/teaphile/mcpaw"


def _systemd_quote(value: str) -> str:
    """Quote a single argument for a systemd ``ExecStart=`` line.

    Control characters are dropped first: a newline inside a unit file would
    start a new directive, which is exactly the injection we must prevent.
    """
    value = re.sub(r"[\x00-\x1f\x7f]", "", value)
    if re.fullmatch(r"[A-Za-z0-9_@+=:,./-]+", value):
        return value
    escaped = (value.replace("\\", "\\\\").replace('"', '\\"')
               .replace("$", "\\$").replace("%", "%%").replace("`", "\\`"))
    return f'"{escaped}"'


# ------------------------------------------------------------------ linux ---


def _systemd_dir() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd" / "user"


def _systemd_unit() -> Path:
    return _systemd_dir() / f"{config.SERVICE_NAME}.service"


def _systemd_available() -> bool:
    if not shutil_which("systemctl"):
        return False
    return _run(["systemctl", "--user", "show-environment"]).returncode == 0


def _systemd_write() -> None:
    _systemd_dir().mkdir(parents=True, exist_ok=True)
    exec_start = " ".join(_systemd_quote(part) for part in _unit_cmd())
    working_dir = _systemd_quote(str(Path.home()))
    log = _systemd_quote(str(config.logs_dir() / "service.log"))
    repo = _safe_repo_url(os.environ.get("MCP_ANYWHERE_REPO", ""))
    unit = f"""[Unit]
{MANAGED_MARKER}
Description=MCPANYWHERE agent (user-level MCP server)
Documentation={repo}
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart={exec_start}
Restart=always
RestartSec=5
WorkingDirectory={working_dir}
Environment=PYTHONUNBUFFERED=1
UMask=0077
NoNewPrivileges=true
StandardOutput=append:{log}
StandardError=append:{log}

[Install]
WantedBy=default.target
"""
    config.atomic_write_text(_systemd_unit(), unit, mode=0o600)


def _systemd_install() -> str:
    _systemd_write()
    _run(["systemctl", "--user", "daemon-reload"])
    result = _run(["systemctl", "--user", "enable", "--now",
                   f"{config.SERVICE_NAME}.service"])
    if result.returncode != 0:
        raise ServiceError(result.stderr.strip() or "systemctl enable failed")
    user = os.environ.get("USER", "")
    note = ""
    if user and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", user) and shutil_which("loginctl"):
        linger = _run(["loginctl", "enable-linger", user])
        if linger.returncode != 0:
            note = " (linger not enabled; starts at login instead of boot)"
    return f"systemd user service installed{note}"


def _cron_install() -> str:
    if not shutil_which("crontab"):
        raise ServiceError("no systemd user session and no crontab available")
    line = " ".join([
        "@reboot", "sleep", "20", "&&",
        *[shlex.quote(part) for part in _unit_cmd()],
        ">>", shlex.quote(str(config.logs_dir() / "service.log")), "2>&1",
        f"# {config.SERVICE_NAME} {MANAGED_MARKER.lstrip('# ')}",
    ])
    current = _run(["crontab", "-l"]).stdout
    keep = [line for line in current.splitlines()
            if not any(marker in line for marker in MANAGED_MARKERS)]
    keep.append(line)
    proc = _run(["crontab", "-"], input_text="\n".join(keep) + "\n")
    if proc.returncode != 0:
        raise ServiceError(proc.stderr.strip() or "crontab install failed")
    return "cron @reboot entry installed (systemd unavailable)"


# -------------------------------------------------------------------- mac ---


def _launchd_plist() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def _xml(value: str) -> str:
    """Escape a value for a plist <string>. Escaping only - never parses XML."""
    return (str(value).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;").replace("'", "&apos;"))


def _launchd_install() -> str:
    path = _launchd_plist()
    path.parent.mkdir(parents=True, exist_ok=True)
    args = "".join(f"        <string>{_xml(part)}</string>\n" for part in _unit_cmd())
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{_xml(LAUNCHD_LABEL)}</string>
    <key>ProgramArguments</key>
    <array>
{args}    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>ThrottleInterval</key><integer>5</integer>
    <key>Umask</key><integer>63</integer>
    <key>StandardOutPath</key><string>{_xml(config.logs_dir() / 'service.log')}</string>
    <key>StandardErrorPath</key><string>{_xml(config.logs_dir() / 'service.log')}</string>
</dict>
</plist>
"""
    config.atomic_write_text(path, plist, mode=0o600)
    _run(["launchctl", "unload", "-w", str(path)])
    result = _run(["launchctl", "load", "-w", str(path)])
    if result.returncode != 0:
        raise ServiceError(result.stderr.strip() or "launchctl load failed")
    return "LaunchAgent installed (runs at login, kept alive)"


# ---------------------------------------------------------------- windows ---


def _windows_python() -> str:
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    return str(pythonw if pythonw.exists() else Path(sys.executable))


def _windows_install() -> str:
    command = f'"{_windows_python()}" -m mcp_anywhere up --foreground'
    _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    result = _run([
        "schtasks", "/Create", "/F", "/SC", "ONLOGON", "/TN", TASK_NAME,
        "/TR", command, "/RL", "LIMITED",
    ])
    if result.returncode != 0:
        raise ServiceError(result.stderr.strip() or result.stdout.strip())
    _run(["schtasks", "/Run", "/TN", TASK_NAME])
    return "Scheduled Task installed (runs at logon)"


# --------------------------------------------------------------- dispatch ---


def install() -> str:
    if IS_WINDOWS:
        return _windows_install()
    if IS_MAC:
        return _launchd_install()
    if _systemd_available():
        try:
            return _systemd_install()
        except ServiceError as exc:
            print(f"systemd install failed ({exc}); falling back to cron")
    return _cron_install()


def _owns(path: Path) -> bool:
    """True only when a service file carries one of our managed-by markers."""
    try:
        text = path.read_text("utf-8", "replace")
        return any(marker in text for marker in MANAGED_MARKERS)
    except OSError:
        return False


def uninstall() -> None:
    if IS_WINDOWS:
        _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
        return
    if IS_MAC:
        path = _launchd_plist()
        if path.exists() and _owns(path):
            _run(["launchctl", "unload", "-w", str(path)])
            path.unlink(missing_ok=True)
        return
    if _systemd_unit().exists() and _owns(_systemd_unit()):
        _run(["systemctl", "--user", "disable", "--now",
              f"{config.SERVICE_NAME}.service"])
        _systemd_unit().unlink(missing_ok=True)
        _run(["systemctl", "--user", "daemon-reload"])
    if shutil_which("crontab"):
        current = _run(["crontab", "-l"]).stdout
        keep = [line for line in current.splitlines()
                if not any(marker in line for marker in MANAGED_MARKERS)]
        if len(keep) != len(current.splitlines()):
            _run(["crontab", "-"], input_text="\n".join(keep) + "\n")


def restart() -> None:
    if IS_WINDOWS:
        _run(["schtasks", "/End", "/TN", TASK_NAME])
        _run(["schtasks", "/Run", "/TN", TASK_NAME])
    elif IS_MAC:
        path = _launchd_plist()
        _run(["launchctl", "unload", "-w", str(path)])
        _run(["launchctl", "load", "-w", str(path)])
    elif _systemd_unit().exists() and _owns(_systemd_unit()):
        _run(["systemctl", "--user", "restart", f"{config.SERVICE_NAME}.service"])


def stop() -> None:
    if IS_WINDOWS:
        _run(["schtasks", "/End", "/TN", TASK_NAME])
    elif IS_MAC:
        _run(["launchctl", "unload", "-w", str(_launchd_plist())])
    elif _systemd_unit().exists() and _owns(_systemd_unit()):
        _run(["systemctl", "--user", "stop", f"{config.SERVICE_NAME}.service"])


def status() -> dict:
    info = {"installed": False, "active": False,
            "detail": "not installed", "manager": "none"}
    if IS_WINDOWS:
        result = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST"])
        info.update(installed=result.returncode == 0,
                    active="Running" in result.stdout,
                    detail="scheduled task" if result.returncode == 0 else "no scheduled task",
                    manager="schtasks")
        return info
    if IS_MAC:
        result = _run(["launchctl", "list"])
        loaded = LAUNCHD_LABEL in result.stdout
        info.update(installed=_launchd_plist().exists(), active=loaded,
                    detail="LaunchAgent loaded" if loaded else "LaunchAgent not loaded",
                    manager="launchd")
        return info
    if _systemd_unit().exists() and shutil_which("systemctl"):
        if not _owns(_systemd_unit()):
            info.update(detail="service file belongs to another installation",
                        manager="systemd")
            return info
        result = _run(["systemctl", "--user", "is-active",
                       f"{config.SERVICE_NAME}.service"])
        state = result.stdout.strip() or "unknown"
        info.update(installed=True, active=state == "active",
                    detail=f"systemd: {state}", manager="systemd")
        return info
    if shutil_which("crontab"):
        current = _run(["crontab", "-l"]).stdout
        if any(marker in current for marker in MANAGED_MARKERS):
            info.update(installed=True, active=True,
                        detail="cron @reboot entry present", manager="cron")
    return info
