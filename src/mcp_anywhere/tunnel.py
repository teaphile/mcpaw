"""Public reachability: a supervised tunnel with verified binary downloads.

Providers
---------
``none``        local only (http://127.0.0.1:PORT)
``quick``       Cloudflare quick tunnel, ephemeral hostname (testing only)
``cloudflare``  named Cloudflare tunnel, stable hostname (needs your domain)
``ngrok``       ngrok, optionally a reserved static domain
``tailscale``   Tailscale Funnel, stable https://<host>.<tailnet>.ts.net

Every hostname belongs to the user. There is no shared public endpoint and no
authentication-free mode anywhere in this project.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from . import config
from .security import validate_public_url

IS_WINDOWS = sys.platform == "win32"
EXE = ".exe" if IS_WINDOWS else ""

TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.I)
NGROK_RE = re.compile(r'"url"\s*:\s*"(https://[^"\s]+\.ngrok[^"\s]*)"', re.I)

#: Only these hosts may serve executable downloads. Anything else (including a
#: hostname that appears in a config file or tunnel log) is refused.
DOWNLOAD_HOSTS = {
    "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
    "bin.equinox.io", "bin.equinox.io.cdn.cloudflare.net",
    "releases.cloudflare.com", "pkgs.tailscale.com",
}
MAX_DOWNLOAD_BYTES = 300 * 1024 * 1024
MAX_ARCHIVE_MEMBER_BYTES = 300 * 1024 * 1024


class DownloadError(RuntimeError):
    pass


def bin_dir() -> Path:
    path = config.data_dir() / "bin"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    if machine in ("armv7l", "armv6l", "arm"):
        return "arm"
    raise DownloadError(f"unsupported CPU architecture: {machine}")


def _validate_download_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.username or parts.password:
        raise DownloadError("download URL must be plain HTTPS without credentials")
    host = (parts.hostname or "").lower()
    if host not in DOWNLOAD_HOSTS:
        raise DownloadError(f"download host is not allowlisted: {host}")
    return url


def _download(url: str, dest: Path, expected_sha256: str = "") -> None:
    _validate_download_url(url)
    print(f"  downloading {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "mcp-anywhere/1"})
    digest = hashlib.sha256()
    total = 0
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        # _validate_download_url() above pins the scheme to HTTPS and the host
        # to a small allowlist, so urlopen cannot be pointed at file:// etc.
        response = urllib.request.urlopen(request, timeout=180)  # nosec B310
        with response, open(tmp, "wb") as out:  # noqa: SIM115 - streamed download
            declared = response.headers.get("Content-Length")
            if declared and int(declared) > MAX_DOWNLOAD_BYTES:
                raise DownloadError("download is larger than the allowed maximum")
            while True:
                chunk = response.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise DownloadError("download exceeded the allowed maximum")
                digest.update(chunk)
                out.write(chunk)
        if total < 100_000:
            raise DownloadError("download is suspiciously small")
        if expected_sha256:
            if not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256):
                raise DownloadError("expected checksum is not a SHA-256 hex digest")
            if digest.hexdigest().lower() != expected_sha256.lower():
                raise DownloadError("checksum mismatch - refusing to run this binary")
        os.replace(tmp, dest)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _extract(archive: Path, member: str, dest: Path) -> None:
    """Extract one regular file by basename. Never follows archive paths."""
    found = False
    try:
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as bundle:
                for info in bundle.infolist():
                    name = Path(info.filename).name
                    if name != member or info.is_dir():
                        continue
                    if info.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                        raise DownloadError("archive member is too large")
                    with bundle.open(info) as src, open(dest, "wb") as out:
                        shutil.copyfileobj(src, out, 256 * 1024)
                    found = True
                    break
        else:
            with tarfile.open(archive) as bundle:
                for info in bundle.getmembers():
                    name = Path(info.name).name
                    if name != member or not info.isfile():
                        continue  # symlinks/devices are never extracted
                    if info.size > MAX_ARCHIVE_MEMBER_BYTES:
                        raise DownloadError("archive member is too large")
                    src = bundle.extractfile(info)
                    if src is None:
                        continue
                    with src, open(dest, "wb") as out:
                        shutil.copyfileobj(src, out, 256 * 1024)
                    found = True
                    break
    finally:
        try:
            archive.unlink(missing_ok=True)
        except OSError:
            pass
    if not found:
        raise DownloadError(f"{member} was not found in {archive.name}")


def _checksum_env(name: str) -> str:
    return os.environ.get(f"MCP_{name.upper()}_SHA256", "").strip()


def _install_binary(name: str, urls: list[str], member: str) -> Path:
    """Download into a private 0700 staging directory, then install atomically."""
    target = bin_dir() / f"{name}{EXE}"
    checksum = _checksum_env(name)
    for url in urls:
        staging = Path(tempfile.mkdtemp(prefix=f".{name}-", dir=bin_dir()))
        if os.name == "posix":
            try:
                os.chmod(staging, 0o700)
            except OSError:
                pass
        try:
            _validate_download_url(url)
            staged = staging / f"{name}{EXE}"
            if url.lower().endswith((".zip", ".tgz", ".tar.gz")):
                archive = staging / Path(urllib.parse.urlsplit(url).path).name
                _download(url, archive, "")
                _extract(archive, member, staged)
            else:
                _download(url, staged, "")
            if checksum:
                digest = hashlib.sha256(staged.read_bytes()).hexdigest()
                if digest.lower() != checksum.lower():
                    raise DownloadError("checksum mismatch - refusing to run this binary")
            if not staged.exists() or staged.stat().st_size <= 1_000_000:
                raise DownloadError("downloaded binary is too small")
            if not IS_WINDOWS:
                staged.chmod(0o755)
            os.replace(staged, target)
            return target
        except Exception as exc:  # try the next mirror
            print(f"  {url} failed: {exc}")
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    raise DownloadError(f"could not install {name}; see docs/tunnels.md")


def ensure_cloudflared() -> Path:
    found = shutil.which("cloudflared")
    if found:
        return Path(found)
    local = bin_dir() / f"cloudflared{EXE}"
    if local.exists() and local.stat().st_size > 1_000_000:
        return local
    os_name = "windows" if IS_WINDOWS else "darwin" if sys.platform == "darwin" else "linux"
    arch = _arch()
    base = "https://github.com/cloudflare/cloudflared/releases/latest/download"
    if os_name == "windows":
        urls = [f"{base}/cloudflared-windows-{arch}.exe"]
    elif os_name == "darwin":
        urls = [f"{base}/cloudflared-darwin-{arch}.tgz"]
    else:
        urls = [f"{base}/cloudflared-linux-{arch}"]
    return _install_binary("cloudflared", urls, f"cloudflared{EXE}")


def ensure_ngrok() -> Path:
    found = shutil.which("ngrok")
    if found:
        return Path(found)
    local = bin_dir() / f"ngrok{EXE}"
    if local.exists() and local.stat().st_size > 1_000_000:
        return local
    os_name = "windows" if IS_WINDOWS else "darwin" if sys.platform == "darwin" else "linux"
    arch = _arch()
    ext = "zip" if os_name in ("windows", "darwin") else "tgz"
    url = f"https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-{os_name}-{arch}.{ext}"
    return _install_binary("ngrok", [url], f"ngrok{EXE}")


# ---------------------------------------------------------------------------
# Provider auto-detection
# ---------------------------------------------------------------------------


def _command_ok(cmd: list[str], timeout: int = 10) -> bool:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def ngrok_config_path() -> Path:
    """Private ngrok config written from ``NGROK_AUTHTOKEN`` (never argv)."""
    return config.data_dir() / "ngrok.yml"


def _default_ngrok_config_paths() -> list[Path]:
    home = Path.home()
    if IS_WINDOWS:
        root = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
        return [root / "ngrok" / "ngrok.yml"]
    if sys.platform == "darwin":
        return [home / "Library" / "Application Support" / "ngrok" / "ngrok.yml"]
    return [home / ".config" / "ngrok" / "ngrok.yml", home / ".ngrok2" / "ngrok.yml"]


def prepare_ngrok_credentials() -> Path | None:
    """Persist the authtoken for a headless service, without a shell or argv.

    User services do not inherit the installer shell's environment, so a token
    present only in that shell would disappear after the first reboot. Write a
    ``0600`` ngrok config in the private data directory instead. A JSON string
    is a valid YAML double-quoted scalar, so control characters are escaped.
    """
    token = os.environ.get("NGROK_AUTHTOKEN", "").strip()
    path = ngrok_config_path()
    if token:
        if len(token) > 4096 or any(ord(char) < 32 or ord(char) == 127 for char in token):
            raise ValueError("NGROK_AUTHTOKEN contains invalid characters")
        payload = 'version: "2"\nauthtoken: ' + json.dumps(token) + "\n"
        config.atomic_write_text(path, payload, mode=0o600)
        return path
    return path if path.exists() else None


def detect_provider() -> tuple[str, str]:
    """Pick the most permanent provider that is *already* usable on this host.

    Returns ``(provider, human_reason)``. No credentials are ever created or
    requested automatically: a stable URL requires the user's own account.
    """
    if shutil.which("tailscale") and _command_ok(["tailscale", "status", "--json"], 8):
        return "tailscale", "Tailscale is installed and logged in (stable *.ts.net URL)"
    ngrok_configs = [ngrok_config_path(), *_default_ngrok_config_paths()]
    if os.environ.get("NGROK_AUTHTOKEN") or any(path.is_file() for path in ngrok_configs):
        return "ngrok", "ngrok credentials found (use MCP_DOMAIN for a reserved domain)"
    cloudflared_cfg = Path.home() / ".cloudflared"
    try:
        if cloudflared_cfg.is_dir() and any(cloudflared_cfg.glob("*.json")):
            return "cloudflare", "named Cloudflare tunnel credentials found"
    except OSError:
        pass
    if os.environ.get("MCP_DOMAIN"):
        return "cloudflare", "MCP_DOMAIN is set"
    # A permanent MCP must not depend on an ephemeral hostname. Without a
    # provider the user owns, install a permanent local-only service instead.
    return "none", "no stable provider found (permanent local service; add a tunnel later)"


PROVIDER_NOTES = {
    "none": "Permanent local service. No public URL, no inbound internet, no tunnel binary.",
    "quick": "EPHEMERAL: hostname changes on every restart. Opt-in testing mode only.",
    "tailscale": "PERMANENT: https://<machine>.<tailnet>.ts.net, no domain needed.",
    "ngrok": "PERMANENT with a reserved domain; needs an ngrok authtoken.",
    "cloudflare": "PERMANENT: your own domain, needs a named tunnel.",
}


def _port_ready(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.25)
    return False


class Tunnel:
    """Start, watch and restart a tunnel child process."""

    def __init__(self, cfg: dict, on_url=None, on_host=None):
        self.cfg = cfg
        self.provider = (cfg.get("tunnel") or {}).get("provider", "none")
        self.port = int(cfg["port"])
        self.on_url = on_url
        self.on_host = on_host
        self.log_path = config.logs_dir() / "tunnel.log"
        self._proc: subprocess.Popen | None = None
        self._url: str | None = None
        self._lock = threading.Lock()
        self._offset = 0
        self._failures = 0

    @property
    def url(self) -> str | None:
        with self._lock:
            return self._url

    def supervise(self, stop_event: threading.Event) -> None:
        if self.provider in ("", "none"):
            self._publish(f"http://127.0.0.1:{self.port}")
            return
        while not stop_event.is_set():
            try:
                if self._proc is None or self._proc.poll() is not None:
                    self._start()
                if self.url is None:
                    self._discover(stop_event, deadline=60)
                if self.url is not None:
                    self._failures = 0
            except Exception as exc:
                self._failures += 1
                print(f"[tunnel] {type(exc).__name__}: {exc}")
            delay = min(60, 5 * (2 ** min(self._failures, 4)))
            stop_event.wait(delay)
        self.stop()

    def stop(self) -> None:
        proc = self._proc
        if not proc or proc.poll() is not None:
            return
        if not IS_WINDOWS:
            try:
                os.killpg(os.getpgid(proc.pid), 15)
            except (OSError, ProcessLookupError):
                proc.terminate()
        else:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    # -- internals -----------------------------------------------------------
    def _publish(self, url: str) -> None:
        clean = validate_public_url(url)
        with self._lock:
            changed = self._url != clean
            self._url = clean
        if changed:
            if self.on_host:
                self.on_host(clean)
            if self.on_url:
                self.on_url(clean)

    def _start(self) -> None:
        if not _port_ready(self.port, timeout=30):
            raise RuntimeError(f"local port {self.port} never opened")
        with self._lock:
            self._url = None
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if self.log_path.exists() and self.log_path.stat().st_size > 2_000_000:
            self.log_path.unlink(missing_ok=True)
        handle = open(self.log_path, "ab")  # noqa: SIM115 - kept open for the child process
        self._offset = handle.tell()

        cmd = self._command()
        print(f"[tunnel] starting {self.provider}: {' '.join(cmd)}")
        kwargs: dict = {
            "stdout": handle,
            "stderr": subprocess.STDOUT,
            "stdin": subprocess.DEVNULL,
        }
        if IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        self._proc = subprocess.Popen(cmd, **kwargs)

    def _command(self) -> list[str]:
        tunnel = self.cfg.get("tunnel") or {}
        if self.provider == "quick":
            return [
                str(ensure_cloudflared()), "tunnel", "--url",
                f"http://127.0.0.1:{self.port}", "--no-autoupdate",
                "--edge-ip-version", "4", "--protocol", "http2",
            ]
        if self.provider == "cloudflare":
            name = tunnel.get("name", "")
            if not name:
                raise RuntimeError("a named Cloudflare tunnel needs a tunnel name")
            return [str(ensure_cloudflared()), "tunnel", "--no-autoupdate", "run", name]
        if self.provider == "ngrok":
            binary = str(ensure_ngrok())
            # Never put the authtoken in argv: `ps` exposes process arguments.
            # The installer writes a private 0600 config; otherwise ngrok's own
            # config or NGROK_AUTHTOKEN in the environment is used.
            credentials = prepare_ngrok_credentials()
            cmd = [binary]
            if credentials:
                cmd += ["--config", str(credentials)]
            cmd += ["http", str(self.port), "--log", "stdout", "--log-format", "json"]
            domain = tunnel.get("domain", "")
            if domain:
                domain = domain.removeprefix("https://").removeprefix("http://")
                cmd += ["--url", f"https://{domain}"]
            return cmd
        if self.provider == "tailscale":
            binary = shutil.which("tailscale")
            if not binary:
                raise RuntimeError("tailscale is not installed")
            return [binary, "funnel", "--bg", str(self.port)]
        raise RuntimeError(f"unknown tunnel provider: {self.provider}")

    def _discover(self, stop_event: threading.Event, deadline: float) -> None:
        tunnel = self.cfg.get("tunnel") or {}
        if self.provider == "tailscale":
            self._publish(self._tailscale_url())
            return
        if self.provider == "cloudflare":
            domain = tunnel.get("domain", "")
            if domain:
                self._publish(domain if domain.startswith("http") else f"https://{domain}")
            return

        until = time.time() + deadline
        while time.time() < until and not stop_event.is_set():
            text = self._read_log()
            match = (TRYCLOUDFLARE_RE.search(text) if self.provider == "quick"
                     else NGROK_RE.search(text))
            registered = "Registered tunnel connection" in text
            if match and (self.provider != "quick" or registered):
                self._publish(match.group(1) if match.lastindex else match.group(0))
                return
            if self._proc and self._proc.poll() is not None:
                return
            time.sleep(0.5)
        if self._proc and self._proc.poll() is None:
            print("[tunnel] no edge registration yet, restarting tunnel")
            self.stop()
            self._proc = None

    def _read_log(self) -> str:
        try:
            with open(self.log_path, "rb") as handle:
                handle.seek(self._offset)
                return handle.read(512 * 1024).decode("utf-8", "replace")
        except OSError:
            return ""

    @staticmethod
    def _tailscale_url() -> str:
        result = subprocess.run(["tailscale", "status", "--json"],
                                capture_output=True, text=True, timeout=30)
        data = json.loads(result.stdout or "{}")
        dns = (data.get("Self") or {}).get("DNSName", "").rstrip(".")
        if not dns:
            raise RuntimeError("could not read the Tailscale DNS name")
        return f"https://{dns}"
