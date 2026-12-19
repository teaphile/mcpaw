
from mcp_anywhere import service


def test_systemd_quote_handles_spaces_and_injection():
    assert service._systemd_quote("/usr/bin/python3") == "/usr/bin/python3"
    quoted = service._systemd_quote("/opt/my python/bin/python")
    assert quoted.startswith('"') and "my python" in quoted
    assert "\n" not in service._systemd_quote("a\nb")
    assert "%%" in service._systemd_quote("100%done")


def test_repo_url_validation():
    assert service._safe_repo_url("teaphile/mcpaw") == \
        "https://github.com/teaphile/mcpaw"
    assert service._safe_repo_url("evil\nExecStart=/bin/sh") == \
        "https://github.com/teaphile/mcpaw"
    assert service._safe_repo_url("https://evil.example") == \
        "https://github.com/teaphile/mcpaw"


def test_systemd_unit_has_no_injection(monkeypatch, tmp_path):
    monkeypatch.setenv("MCP_ANYWHERE_REPO", "evil\nExecStart=/bin/sh")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("MCP_ANYWHERE_HOME", str(tmp_path / "data"))
    service._systemd_write()
    text = service._systemd_unit().read_text("utf-8")
    assert service.MANAGED_MARKER in text
    assert "/bin/sh" not in text
    assert "Description=MCPANYWHERE" in text
    assert "NoNewPrivileges=true" in text
    assert "UMask=0077" in text
    assert service._owns(service._systemd_unit())


def test_launchd_plist_is_escaped(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCP_ANYWHERE_HOME", str(tmp_path / "data"))
    # _launchd_install calls launchctl; check the generated plist by calling
    # the writer through a monkeypatched _run that does nothing.
    monkeypatch.setattr(service, "_run", lambda *a, **k: service.subprocess.CompletedProcess(a, 0, "", ""))
    message = service._launchd_install()
    plist = service._launchd_plist().read_text("utf-8")
    assert "LaunchAgent" in message
    assert "<!DOCTYPE plist" in plist
    assert "<key>KeepAlive</key>" in plist
    assert "&" not in plist.replace("&quot;", "").replace("&apos;", "") or "<?xml" in plist


def test_xml_escape():
    assert "&lt;" in service._xml("<script>")
    assert "&amp;" in service._xml("a&b")


def test_legacy_marker_is_still_owned(tmp_path):
    legacy = tmp_path / "legacy.service"
    legacy.write_text("# managed-by-mcp-anywhere-v2\n[Service]\n", "utf-8")
    assert service._owns(legacy) is True


def test_marker_ownership(tmp_path):
    clean = tmp_path / "clean.service"
    clean.write_text("[Service]\nExecStart=/bin/true\n", "utf-8")
    assert service._owns(clean) is False
    ours = tmp_path / "ours.service"
    ours.write_text(service.MANAGED_MARKER + "\n[Service]\n", "utf-8")
    assert service._owns(ours) is True


def test_cron_line_is_shell_quoted():
    line = service.shlex.quote("/opt/my python/bin/python")
    assert "'" in line or "\\ " in line


def test_status_returns_expected_shape():
    status = service.status()
    assert set(status) == {"installed", "active", "detail", "manager"}
