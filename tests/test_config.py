import json
import os
import stat

import pytest

from mcp_anywhere import config
from mcp_anywhere.policy import Policy


def test_defaults_are_valid():
    cfg = config.validate_config({})
    assert cfg["port"] == 8000
    assert cfg["host"] == "127.0.0.1"
    assert cfg["schema_version"] == config.SCHEMA_VERSION
    assert cfg["deny_dangerous"] is True
    assert cfg["health_public"] is False
    # Destructive tools are opt-in by default.
    assert "delete_path" in cfg["tools"]["deny"]
    # Safe first-install baseline.
    assert cfg["profile"] == "readonly"
    assert cfg["read_only"] is True
    assert cfg["allow_shell"] is False
    assert cfg["approvals"]["mode"] == "sensitive"
    assert cfg["allowed_roots"] == ["~"]
    assert cfg["execution"] == {"backend": "auto", "allow_unsafe": False}


@pytest.mark.parametrize("value", [0, -1, 70000, "abc", None, True])
def test_invalid_port_rejected(value):
    with pytest.raises(config.ConfigError):
        config.validate_config({"port": value})


@pytest.mark.parametrize("value", ["evil.com\nExecStart=/bin/sh", "http://x", "a b", "u@host"])
def test_invalid_host_rejected(value):
    with pytest.raises(config.ConfigError):
        config.validate_config({"host": value})


def test_invalid_enums_rejected():
    for key, value in [
        ("profile", "yolo"), ("log_level", "chatty"),
        ("tunnel", {"provider": "magic"}),
        ("approvals", {"mode": "sometimes"}),
        ("command_policy", {"mode": "vibes"}),
        ("execution", {"backend": "magic"}),
    ]:
        with pytest.raises(config.ConfigError):
            config.validate_config({key: value})


def test_read_only_forces_shell_off():
    cfg = config.validate_config({"read_only": True, "allow_shell": True})
    assert cfg["allow_shell"] is False


def test_auth_must_have_one_method():
    with pytest.raises(config.ConfigError):
        config.validate_config({"auth": {"allow_path_token": False, "allow_bearer": False}})


def test_lists_reject_control_characters():
    with pytest.raises(config.ConfigError):
        config.validate_config({"allowed_roots": ["/tmp\nExecStart=x"]})


def test_env_overrides():
    # os.pathsep is ';' on Windows, so the list separator must be platform-native.
    roots = os.pathsep.join(("/a", "/b"))
    overrides = config._env_overrides({
        "MCP_PORT": "9123", "MCP_DENY_DANGEROUS": "0",
        "MCP_ALLOW_SHELL": "false", "MCP_ALLOWED_ROOTS": roots,
        "MCP_TUNNEL": "tailscale", "MCP_APPROVALS": "all",
    })
    merged = config._merge(config.DEFAULTS, overrides)
    cfg = config.validate_config(merged)
    assert cfg["port"] == 9123
    assert cfg["deny_dangerous"] is False
    assert cfg["allow_shell"] is False
    assert cfg["allowed_roots"] == ["/a", "/b"]
    assert cfg["tunnel"]["provider"] == "tailscale"
    assert cfg["approvals"]["mode"] == "all"


def test_bad_env_override_is_reported(monkeypatch):
    monkeypatch.setenv("MCP_PORT", "not-a-number")
    with pytest.raises(config.ConfigError) as exc:
        config.load_config()
    assert "MCP_PORT" in str(exc.value)


def test_save_load_roundtrip_and_permissions(tmp_path):
    cfg = config.validate_config({"port": 8123})
    config.save_config(cfg)
    path = config.config_path()
    assert json.loads(path.read_text())["port"] == 8123
    assert config.load_config()["port"] == 8123
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_corrupt_config_is_quarantined():
    path = config.config_path()
    path.write_text("{not json", "utf-8")
    cfg = config.load_config()
    assert cfg["port"] == 8000
    assert path.with_suffix(".json.invalid").exists()


def test_profiles():
    ro = config.apply_profile("readonly")
    assert ro["read_only"] is True and ro["allow_shell"] is False
    assert "run_command" not in Policy(ro).enabled_tools()
    power = config.apply_profile("power")
    assert "delete_path" in Policy(power).enabled_tools()
    paranoid = config.apply_profile("paranoid")
    assert paranoid["approvals"]["mode"] == "all"
    assert paranoid["command_policy"]["mode"] == "allowlist"
    with pytest.raises(config.ConfigError):
        config.apply_profile("nope")


def test_atomic_write_is_atomic_and_private(tmp_path):
    path = tmp_path / "secret"
    config.atomic_write_text(path, "hello\n")
    assert path.read_text() == "hello\n"
    assert not list(tmp_path.glob(".secret.*"))
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_state_is_private(tmp_path):
    config.write_state({"url": "https://example.ts.net"})
    assert config.read_state()["url"] == "https://example.ts.net"
    if os.name == "posix":
        assert stat.S_IMODE(config.state_path().stat().st_mode) == 0o600


def test_default_allowed_hosts():
    cfg = config.validate_config({"tunnel": {"provider": "quick"}})
    hosts = config.default_allowed_hosts(cfg)
    assert "127.0.0.1:*" in hosts
    assert "*.trycloudflare.com" in hosts
    assert "localhost" in hosts


def test_allowed_origins_are_validated():
    cfg = config.validate_config({"allowed_origins": [
        "https://app.example.com", "http://127.0.0.1:8000",
    ]})
    assert cfg["allowed_origins"] == [
        "https://app.example.com", "http://127.0.0.1:8000",
    ]
    for bad in ("javascript:alert(1)", "https://user:pass@example.com",
                "https://example.com/path", "not-a-url", "https://app.example.com?x=1"):
        with pytest.raises(config.ConfigError):
            config.validate_config({"allowed_origins": [bad]})


def test_bracketed_ipv6_host_patterns_are_accepted():
    cfg = config.validate_config({
        "allowed_hosts": ["[::1]:*", "*.example.com", "mcp.example.com:*"],
    })
    assert cfg["allowed_hosts"] == [
        "[::1]:*", "*.example.com", "mcp.example.com:*",
    ]
    with pytest.raises(config.ConfigError):
        config.validate_config({"host": "[::1]"})
    with pytest.raises(config.ConfigError):
        config.validate_config({"allowed_hosts": ["[not-ipv6]:*"]})
