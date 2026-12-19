import json
import os
import sys
from pathlib import Path

import pytest

from mcp_anywhere import config
from mcp_anywhere.audit import NullAudit
from mcp_anywhere.tools import Toolbox, ToolError, scrubbed_environment


def make(tmp_path, **overrides):
    # Tests explicitly opt into capability, the way an operator runs
    # `access profile power` plus execution.allow_unsafe. Safe defaults are
    # covered in test_policy.py.
    base = {"allowed_roots": [str(tmp_path)], "read_only": False,
            "allow_shell": True, "approvals": {"mode": "off", "timeout": 5,
                                               "tools": []},
            "execution": {"backend": "unsafe-direct", "allow_unsafe": True}}
    base.update(overrides)
    cfg = config.validate_config(base)
    return Toolbox(cfg, audit=NullAudit())


def test_write_read_roundtrip(tmp_path):
    box = make(tmp_path)
    path = tmp_path / "nested" / "file.txt"
    assert "atomic" in box.write_file(str(path), "hello")
    assert box.read_file(str(path)) == "hello"
    box.write_file(str(path), " world", append=True)
    assert box.read_file(str(path)) == "hello world"


def test_read_offset_and_binary(tmp_path):
    box = make(tmp_path)
    path = tmp_path / "file.txt"
    path.write_text("abcdefghij")
    assert box.read_file(str(path), offset=3, max_bytes=2) .startswith("... [starting at byte 3]")
    assert "cd" in box.read_file(str(path), offset=2, max_bytes=2)
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\x00\x01\x02")
    assert "binary" in box.read_file(str(blob)).lower()


def test_replace(tmp_path):
    box = make(tmp_path)
    path = tmp_path / "code.py"
    box.write_file(str(path), "a = 1\nb = 1\n")
    result = json.loads(box.replace_in_file(str(path), "= 1", "= 2"))
    assert result["replacements"] == 2
    assert "a = 2" in box.read_file(str(path))
    with pytest.raises(ToolError):
        box.replace_in_file(str(path), "missing", "x")
    with pytest.raises(ToolError):
        box.replace_in_file(str(path), "", "x")


def test_list_dir_and_recursion(tmp_path):
    box = make(tmp_path)
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "deep.txt").write_text("y")
    flat = json.loads(box.list_dir(str(tmp_path)))
    assert {e["name"] for e in flat["entries"]} == {"a.txt", "sub"}
    deep = json.loads(box.list_dir(str(tmp_path), recursive=True))
    assert any("deep.txt" in e["path"] for e in deep["entries"])
    globbed = json.loads(box.list_dir(str(tmp_path), pattern="*.txt"))
    assert [e["name"] for e in globbed["entries"]] == ["a.txt"]


def test_list_dir_cap(tmp_path):
    box = make(tmp_path, max_list_entries=2)
    for index in range(5):
        (tmp_path / f"f{index}").write_text("x")
    result = json.loads(box.list_dir(str(tmp_path)))
    assert result["count"] == 2 and result["truncated"] is True


def test_stat_hash_search(tmp_path):
    box = make(tmp_path)
    path = tmp_path / "code.py"
    box.write_file(str(path), "needle in a haystack\n")
    assert json.loads(box.stat_path(str(path)))["type"] == "file"
    assert len(json.loads(box.hash_file(str(path)))["sha256"]) == 64
    found = json.loads(box.search_files(str(tmp_path), content_query="needle"))
    assert found["count"] == 1 and found["matches"][0]["line"] == 1


def test_jail_blocks_outside_and_own_secrets(tmp_path):
    box = make(tmp_path)
    with pytest.raises(ToolError):
        box.read_file("/etc/passwd")
    with pytest.raises(ToolError):
        box.read_file(str(config.tokens_path()))
    with pytest.raises(ToolError):
        box.write_file("/etc/evil", "x")


def test_symlink_escape_blocked(tmp_path):
    box = make(tmp_path)
    outside = tmp_path.parent / "outside-secret.txt"
    outside.write_text("secret")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ToolError):
        box.read_file(str(link))


def test_write_size_limit(tmp_path):
    box = make(tmp_path, max_write_bytes=4)
    with pytest.raises(ToolError):
        box.write_file(str(tmp_path / "big"), "12345")


def test_destructive_tools_disabled_by_default(tmp_path):
    box = make(tmp_path)
    path = tmp_path / "f"
    box.write_file(str(path), "x")
    with pytest.raises(ToolError) as exc:
        box.delete_path(str(path))
    assert exc.value.code == "tool_disabled"


def test_destructive_tools_opt_in(tmp_path):
    box = make(tmp_path, tools={"allow": [], "deny": []})
    path = tmp_path / "f"
    box.write_file(str(path), "x")
    assert json.loads(box.copy_path(str(path), str(tmp_path / "g")))["bytes"] == 1
    assert json.loads(box.move_path(str(path), str(tmp_path / "h")))["moved"] is True
    assert json.loads(box.delete_path(str(tmp_path / "h")))["deleted"] is True
    assert not path.exists()


def test_delete_refuses_root_and_home(tmp_path):
    box = make(tmp_path, tools={"allow": [], "deny": []})
    with pytest.raises(ToolError):
        box.delete_path(str(tmp_path), recursive=True)  # allowed root
    with pytest.raises(ToolError):
        box.delete_path(str(Path.home()), recursive=True)


def test_run_command(tmp_path):
    box = make(tmp_path)
    result = json.loads(box.run_command("echo hi && echo err >&2"))
    assert result["exit_code"] == 0
    assert "hi" in result["stdout"] and "err" in result["stderr"]


def test_run_command_cwd_defaults_to_jail(tmp_path):
    box = make(tmp_path)
    result = json.loads(box.run_command("pwd"))
    # The structured cwd field is authoritative; `pwd` stdout may use a
    # different spelling (Git Bash reports /c/Users/... for C:\Users\...).
    expected = os.path.normcase(str(tmp_path.resolve()))
    assert os.path.normcase(result["cwd"]) == expected


def test_run_command_denied(tmp_path):
    box = make(tmp_path)
    with pytest.raises(ToolError):
        box.run_command("rm -rf /")


def test_run_command_timeout_kills_process_group(tmp_path):
    box = make(tmp_path, command_timeout=1, max_command_timeout=5)
    marker = tmp_path / "survived"
    command = f"sleep 5; touch {marker}"
    if sys.platform == "win32":
        pytest.skip("posix-specific process-group test")
    result = json.loads(box.run_command(command))
    assert result["timed_out"] is True
    assert not marker.exists()


def test_run_command_output_limit(tmp_path):
    box = make(tmp_path, max_output_chars=100)
    result = json.loads(box.run_command("python -c \"print('x'*500)\""))
    assert len(result["stdout"]) < 200
    assert result["stdout_truncated"] is True


def test_shell_can_be_disabled(tmp_path):
    box = make(tmp_path, allow_shell=False)
    with pytest.raises(ToolError) as exc:
        box.run_command("echo hi")
    assert exc.value.code == "tool_disabled"


def test_env_is_scrubbed(monkeypatch):
    monkeypatch.setenv("NGROK_AUTHTOKEN", "supersecret")
    monkeypatch.setenv("MCP_ANYWHERE_SECRET", "anothersecret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
    monkeypatch.setenv("PATH", os.environ.get("PATH", ""))
    env = scrubbed_environment()
    assert "NGROK_AUTHTOKEN" not in env
    assert "MCP_ANYWHERE_SECRET" not in env
    assert "OPENAI_API_KEY" not in env
    assert "PATH" in env
    assert env["MCP_ANYWHERE_CHILD"] == "1"


def test_server_info_has_no_secrets(tmp_path):
    box = make(tmp_path)
    info = json.loads(box.server_info())
    assert info["server"] == "MCPANYWHERE"
    assert "enabled_tools" in info
    assert "token" not in json.dumps(info).lower()


def test_system_info_is_redacted(tmp_path):
    box = make(tmp_path)
    info = json.loads(box.system_info())
    assert "hostname" not in info and "user" not in info


def test_error_messages_are_sanitised(tmp_path):
    box = make(tmp_path)
    with pytest.raises(ToolError) as exc:
        box.read_file(str(tmp_path / "missing\nwith newline"))
    assert "\n" not in str(exc.value)
