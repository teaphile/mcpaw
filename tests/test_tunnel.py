"""Tunnel supervisor: provider routing, credentials and download staging."""

from __future__ import annotations

import io
import os
import stat
import tarfile
from pathlib import Path

import pytest

from mcp_anywhere import config, tunnel


def test_auto_detect_never_falls_back_to_quick(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("MCP_DOMAIN", raising=False)
    monkeypatch.delenv("NGROK_AUTHTOKEN", raising=False)
    monkeypatch.setattr(tunnel.shutil, "which", lambda _name: None)
    monkeypatch.setattr(tunnel, "ngrok_config_path", lambda: tmp_path / "missing.yml")
    monkeypatch.setattr(tunnel, "_default_ngrok_config_paths",
                        lambda: [tmp_path / "missing-default.yml"])
    provider, reason = tunnel.detect_provider()
    assert provider == "none"
    assert "local" in reason.lower()


def test_ngrok_authtoken_is_never_in_argv(tmp_path, monkeypatch):
    token = "ngrok_test_token_abcdefghijklmnopqrstuvwxyz"
    monkeypatch.setenv("NGROK_AUTHTOKEN", token)
    monkeypatch.setattr(tunnel, "ensure_ngrok", lambda: Path("ngrok"))
    cfg = config.validate_config({
        "tunnel": {"provider": "ngrok", "domain": "my.ngrok-free.app"},
    })
    command = tunnel.Tunnel(cfg)._command()
    joined = " ".join(command)
    assert token not in joined
    assert "--config" in command
    config_path = Path(command[command.index("--config") + 1])
    assert config_path.exists()
    assert token in config_path.read_text("utf-8")
    assert "--url" in command and "https://my.ngrok-free.app" in command
    if os.name == "posix":
        assert stat.S_IMODE(config_path.stat().st_mode) == 0o600


def test_ngrok_authtoken_rejects_control_characters(monkeypatch):
    monkeypatch.setenv("NGROK_AUTHTOKEN", "token\nversion: evil")
    with pytest.raises(ValueError, match="invalid characters"):
        tunnel.prepare_ngrok_credentials()


def test_extract_ignores_symlinks_and_archive_paths(tmp_path):
    archive = tmp_path / "bundle.tgz"
    payload = b"MCPBINARY"
    with tarfile.open(archive, "w:gz") as bundle:
        link = tarfile.TarInfo("cloudflared")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        bundle.addfile(link)
        regular = tarfile.TarInfo("nested/../cloudflared")
        regular.size = len(payload)
        bundle.addfile(regular, io.BytesIO(payload))
    dest = tmp_path / "cloudflared"
    tunnel._extract(archive, "cloudflared", dest)
    assert dest.read_bytes() == payload
    assert not (tmp_path / "etc" / "passwd").exists()
    assert not archive.exists()


def test_install_binary_uses_private_staging_and_cleans_up(monkeypatch):
    def fake_download(_url, dest: Path, _checksum: str = "") -> None:
        dest.write_bytes(b"x" * 1_000_001)

    monkeypatch.setattr(tunnel, "_download", fake_download)
    monkeypatch.delenv("MCP_FAKETOOL_SHA256", raising=False)
    target = tunnel._install_binary(
        "faketool", ["https://github.com/example/faketool"], "faketool"
    )
    assert target.exists() and target.stat().st_size > 1_000_000
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o755
    leftovers = list(target.parent.glob(".faketool-*")) + list(
        target.parent.glob("*.part")
    )
    assert leftovers == []
