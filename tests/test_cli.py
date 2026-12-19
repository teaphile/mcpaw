import argparse
import copy
import json
import os

import pytest

from mcp_anywhere import cli, config
from mcp_anywhere.policy import Policy
from mcp_anywhere.presentation import render as render_banner
from mcp_anywhere.secrets import TokenStore


@pytest.fixture(autouse=True)
def reset_config():
    config.save_config(copy.deepcopy(config.DEFAULTS))
    yield
    config.save_config(copy.deepcopy(config.DEFAULTS))


def test_parser_covers_every_command():
    parser = cli.build_parser()
    commands = ["install", "setup", "up", "down", "restart", "status", "url",
                "doctor", "logs", "audit", "token", "access", "approvals",
                "approve", "deny", "revoke", "config", "uninstall", "stdio",
                "banner", "version"]
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    for name in commands:
        assert name in sub.choices


def test_banner_is_big_framed_and_legible():
    plain = render_banner("1.0.0", color=False)
    assert "#" in plain
    assert plain.startswith("+")
    assert len(plain.splitlines()[0]) > 55
    assert "MCPANYWHERE" not in plain  # it is drawn in block glyphs
    assert "SECURE MCP FOR YOUR MACHINE" in plain
    assert "v1.0.0" in plain
    assert "\033" not in plain


def test_install_dry_run(capsys):
    cli.main(["install", "--tunnel", "none", "--port", "8765", "--dry-run",
              "--yes", "--no-banner"])
    out = capsys.readouterr().out
    assert "DRY RUN" in out
    assert config.load_config()["port"] == 8765
    assert config.load_config()["tunnel"]["provider"] == "none"


def test_install_full_access_requires_acceptance(capsys, monkeypatch, tmp_path):
    safe_root = str(tmp_path)
    config.save_config(config.validate_config({"allowed_roots": [safe_root]}))
    monkeypatch.setattr("builtins.input", lambda *_: "no")
    with pytest.raises(SystemExit):
        cli.main(["install", "--full-access", "--dry-run", "--no-banner"])
    assert config.load_config()["allowed_roots"] == [safe_root]


def test_setup_wizard_with_answers(tmp_path, capsys):
    answers = {
        "exposure": "local", "provider": "none", "profile": "readonly",
        "roots": "workspace", "shell": "no", "approvals": "sensitive",
        "auth": "both", "policy": "allowlist", "persist": "no",
        "port": 8777, "protect_credentials": "yes",
    }
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(answers), "utf-8")
    cli.main(["setup", "--answers", str(path), "--dry-run", "--no-banner"])
    out = capsys.readouterr().out
    assert "SUMMARY" in out and "NOT protected" in out
    cfg = config.load_config()
    assert cfg["read_only"] is True
    assert cfg["allow_shell"] is False
    assert cfg["approvals"]["mode"] == "sensitive"
    assert cfg["command_policy"]["mode"] == "allowlist"
    assert cfg["tunnel"]["provider"] == "none"
    assert cfg["port"] == 8777


def test_access_show_and_grant_revoke(capsys):
    cli.main(["access", "show"])
    assert "TOOL" in capsys.readouterr().out
    cli.main(["access", "grant", "delete_path"])
    assert "delete_path" in Policy(config.load_config()).enabled_tools()
    cli.main(["access", "revoke", "delete_path"])
    assert "delete_path" not in Policy(config.load_config()).enabled_tools()


def test_access_group_and_switches(capsys):
    cli.main(["access", "revoke", "write"])
    cfg = config.load_config()
    assert "write_file" not in Policy(cfg).enabled_tools()
    cli.main(["access", "grant", "write"])
    cli.main(["access", "shell", "off"])
    assert config.load_config()["allow_shell"] is False
    cli.main(["access", "readonly", "on"])
    assert config.load_config()["read_only"] is True
    cli.main(["access", "approvals", "all"])
    assert config.load_config()["approvals"]["mode"] == "all"
    cli.main(["access", "policy", "allowlist"])
    assert config.load_config()["command_policy"]["mode"] == "allowlist"
    cli.main(["access", "rate", "77"])
    assert config.load_config()["rate_limit_per_min"] == 77


def test_access_root_add_remove(tmp_path):
    root = str(tmp_path / "new-root")
    cli.main(["access", "root", "add", root])
    assert root in config.load_config()["allowed_roots"]
    cli.main(["access", "root", "rm", root])
    assert root not in config.load_config()["allowed_roots"]


def test_access_profile(capsys):
    cli.main(["access", "profile", "paranoid"])
    cfg = config.load_config()
    assert cfg["approvals"]["mode"] == "all"
    assert cfg["profile"] == "paranoid"


def test_config_set_reset_path(capsys):
    cli.main(["config", "set", "port", "9999"])
    assert config.load_config()["port"] == 9999
    cli.main(["config", "set", "health_public", "false"])
    assert config.load_config()["health_public"] is False
    cli.main(["config", "reset"])
    assert config.load_config()["port"] == 8000
    cli.main(["config", "path"])
    assert "config" in capsys.readouterr().out


def test_config_set_rejects_unknown_key():
    with pytest.raises(SystemExit):
        cli.main(["config", "set", "totally_made_up", "1"])


def test_token_commands(capsys):
    cli.main(["token"])
    assert "..." in capsys.readouterr().out
    cli.main(["token", "--show"])
    assert len(capsys.readouterr().out.strip()) >= 32
    cli.main(["token", "--list"])
    assert "primary" in capsys.readouterr().out
    cli.main(["token", "--create", "reader", "--scope", "read", "--ttl", "60"])
    assert "created" in capsys.readouterr().out
    records = TokenStore().list()
    extra = [r for r in records if r.name == "reader"]
    assert extra and extra[0].scopes == ["read"]
    cli.main(["token", "--revoke", extra[0].id])
    assert TokenStore().verify(extra[0].value) is None


def test_token_rotate(capsys):
    old = TokenStore().primary_value()
    cli.main(["token", "--rotate"])
    out = capsys.readouterr().out
    assert "new MCP URL" in out
    assert TokenStore().primary_value() != old


def test_approvals_empty(capsys):
    cli.main(["approvals"])
    assert "no pending" in capsys.readouterr().out or "pending" in capsys.readouterr().out


def test_doctor_json(capsys):
    # doctor exits non-zero while the service is not running in the test env.
    try:
        cli.main(["doctor", "--json"])
    except SystemExit:
        pass
    payload = json.loads(capsys.readouterr().out)
    assert "checks" in payload and len(payload["checks"]) > 15


def test_status_url_and_logs(capsys):
    cli.main(["status"])
    assert "MCPANYWHERE" in capsys.readouterr().out
    cli.main(["url"])
    url_output = capsys.readouterr().out
    assert "/t/" in url_output and "/mcp" in url_output
    cli.main(["logs", "-n", "5"])


def test_version_and_banner_commands(capsys):
    cli.main(["version"])
    assert "mcp-anywhere" in capsys.readouterr().out
    cli.main(["banner"])
    assert "#" in capsys.readouterr().out


def test_bad_config_is_reported_not_crashing(tmp_path, monkeypatch):
    config.config_path().write_text("{ broken", "utf-8")
    cli.main(["config", "show"])  # strict=False falls back to defaults
    assert True


def test_public_url_validation_in_cli(capsys):
    config.write_state({"url": "https://user:pass@evil.example/path"})
    cli.main(["url"])
    out = capsys.readouterr().out
    assert "127.0.0.1" in out
    config.write_state({})


def test_install_defaults_are_safe(tmp_path, monkeypatch, capsys):
    workspace = tmp_path / "auto-workspace"
    monkeypatch.setattr(config, "workspace_dir", lambda: workspace)
    cli.main(["install", "--tunnel", "none", "--dry-run", "--yes", "--no-banner"])
    cfg = config.load_config()
    # First install is read-only with a dedicated workspace, not home/disk.
    assert cfg["profile"] == "readonly"
    assert cfg["read_only"] is True
    assert cfg["allow_shell"] is False
    assert cfg["approvals"]["mode"] == "sensitive"
    assert cfg["allowed_roots"] == [str(workspace)]
    assert workspace.is_dir()


def test_setup_abort_writes_nothing(tmp_path, monkeypatch):
    workspace = tmp_path / "wizard-workspace"
    monkeypatch.setattr(config, "workspace_dir", lambda: workspace)
    monkeypatch.setattr(cli, "_ask", lambda question, _answers, _scripted: question["default"])
    replies = iter(["", "", "", "", "NO"])
    monkeypatch.setattr("builtins.input", lambda *_: next(replies))
    before = config.config_path().read_bytes()
    with pytest.raises(SystemExit):
        cli.main(["setup", "--no-banner"])
    assert config.config_path().read_bytes() == before
    assert not workspace.exists()


def test_config_set_handles_url_like_and_json_list_values(capsys):
    cli.main(["config", "set", "allowed_origins", "https://app.example.com"])
    assert config.load_config()["allowed_origins"] == ["https://app.example.com"]
    cli.main(["config", "set", "allowed_hosts", "mcp.example.com:*"])
    assert config.load_config()["allowed_hosts"] == ["mcp.example.com:*"]
    cli.main(["config", "set", "command_policy.allow", '["git status","ls"]'])
    assert config.load_config()["command_policy"]["allow"] == ["git status", "ls"]
    roots = os.pathsep.join([str(os.path.abspath(os.sep + "a")),
                             str(os.path.abspath(os.sep + "b"))])
    cli.main(["config", "set", "allowed_roots", roots])
    assert config.load_config()["allowed_roots"] == roots.split(os.pathsep)
    with pytest.raises(SystemExit):
        cli.main(["config", "set", "allowed_origins", "javascript:alert(1)"])
    with pytest.raises(SystemExit):
        cli.main(["config", "set", "command_policy.allow", '["unterminated"'])


def test_config_set_accepts_bracketed_ipv6_host(capsys):
    cli.main(["config", "set", "allowed_hosts", "[::1]:*"])
    assert config.load_config()["allowed_hosts"] == ["[::1]:*"]


def test_created_token_defaults_to_read_scope(capsys):
    cli.main(["token", "--create", "reader-default"])
    assert "created" in capsys.readouterr().out
    records = TokenStore().list()
    extra = [r for r in records if r.name == "reader-default"]
    assert extra and extra[0].scopes == ["read"]


def test_sync_primary_scopes_command(capsys):
    store = TokenStore()
    store.set_primary_scopes(["read"])
    cli.main(["token", "--sync-scopes"])
    assert "scopes" in capsys.readouterr().out
    primary = TokenStore().primary()
    assert "*" not in primary.scopes
    assert "read_file" in primary.scopes


def test_audit_verify_cli(capsys):
    from mcp_anywhere.audit import AuditLogger

    AuditLogger().event("startup")
    cli.main(["audit"])
    assert "AUDIT LOG" in capsys.readouterr().out
    cli.main(["audit", "--verify"])
    out = capsys.readouterr().out
    assert '"ok": true' in out


def test_doctor_reports_execution_backend(tmp_path, monkeypatch):
    from mcp_anywhere import doctor as doctor_mod

    monkeypatch.setattr(doctor_mod.execution, "bwrap_usable", lambda: False)

    def run(cfg):
        return {c.label: c for c in doctor_mod.run_checks(
            cfg, TokenStore(), {}, lambda _h, _p: False, lambda: False)}

    with_shell = run(config.validate_config(
        {"read_only": False, "allow_shell": True,
         "execution": {"backend": "auto", "allow_unsafe": False}}))
    check = with_shell["execution backend"]
    assert check.status == "warn"
    assert "fail closed" in check.detail
    assert check.hint  # remediation is shown

    no_shell = run(config.validate_config({"allow_shell": False}))
    assert "execution backend" not in no_shell

    unsafe = run(config.validate_config(
        {"read_only": False, "allow_shell": True,
         "execution": {"backend": "unsafe-direct", "allow_unsafe": False}}))
    assert unsafe["execution backend"].status == "warn"
    assert "refuse" in unsafe["execution backend"].detail
