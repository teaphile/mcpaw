import pytest

from mcp_anywhere import config
from mcp_anywhere.approvals import ApprovalQueue
from mcp_anywhere.audit import NullAudit
from mcp_anywhere.policy import ApprovalDenied, CallContext, Policy, PolicyError, QuotaExceeded
from mcp_anywhere.tools import ToolError

CTX = CallContext(request_id="r1", actor="static", scopes=["*"], client="127.0.0.1")


def test_default_tool_set_is_read_only():
    cfg = config.validate_config({})
    enabled = set(Policy(cfg).enabled_tools())
    assert {"read_file", "list_dir", "stat_path", "server_info"} <= enabled
    # Safe first-install defaults: no writes, no shell, no destructive tools.
    assert "write_file" not in enabled
    assert "run_command" not in enabled
    assert "delete_path" not in enabled
    with pytest.raises(PolicyError) as exc:
        Policy(cfg).authorize("write_file", {"path": "x", "content": "y"}, CTX)
    assert exc.value.code == "tool_disabled"


def test_capabilities_are_explicit_opt_in():
    cfg = config.validate_config({"read_only": False, "allow_shell": True,
                                  "approvals": {"mode": "off", "timeout": 5,
                                                "tools": []}})
    enabled = set(Policy(cfg).enabled_tools())
    assert {"write_file", "run_command"} <= enabled
    Policy(cfg).authorize("write_file", {"path": "x", "content": "y"}, CTX)
    Policy(cfg).authorize("run_command", {"command": "ls"}, CTX)


def test_readonly_profile_disables_writes_and_shell():
    cfg = config.apply_profile("readonly")
    enabled = set(Policy(cfg).enabled_tools())
    assert "read_file" in enabled
    assert "write_file" not in enabled and "run_command" not in enabled
    with pytest.raises(PolicyError):
        Policy(cfg).authorize("run_command", {"command": "ls"}, CTX)


def test_shell_disabled():
    cfg = config.validate_config({"allow_shell": False})
    assert "run_command" not in Policy(cfg).enabled_tools()
    with pytest.raises(PolicyError) as exc:
        Policy(cfg).authorize("run_command", {"command": "ls"}, CTX)
    assert exc.value.code == "tool_disabled"


def test_tool_allowlist():
    cfg = config.validate_config({"tools": {"allow": ["read_file"], "deny": []}})
    assert Policy(cfg).enabled_tools() == ["read_file"]


def test_scopes_filter_tools_and_calls():
    cfg = config.validate_config({})
    policy = Policy(cfg)
    assert "run_command" not in policy.enabled_tools(["read"])
    with pytest.raises(PolicyError) as exc:
        policy.authorize("write_file", {"path": "x", "content": "y"},
                         CallContext(scopes=["read"]))
    assert exc.value.code == "scope_denied"
    policy.authorize("read_file", {"path": "x"}, CallContext(scopes=["read_file"]))


def test_read_only_blocks_writes():
    cfg = config.validate_config({"read_only": True})
    with pytest.raises(PolicyError) as exc:
        Policy(cfg).authorize("write_file", {"path": "x", "content": "y"}, CTX)
    assert exc.value.code == "tool_disabled"


def test_quota():
    cfg = config.validate_config({"quota": {"max_calls_per_hour": 2}})
    policy = Policy(cfg)
    policy.authorize("read_file", {"path": "x"}, CTX)
    policy.authorize("read_file", {"path": "x"}, CTX)
    with pytest.raises(QuotaExceeded):
        policy.authorize("read_file", {"path": "x"}, CTX)


def test_approval_required_and_denied(tmp_path):
    import threading
    import time

    queue = ApprovalQueue(base=tmp_path / "approvals")
    cfg = config.validate_config({
        "approvals": {"mode": "all", "timeout": 5, "tools": []},
    })
    policy = Policy(cfg, audit=NullAudit(), approvals=queue)

    def operator_denies():
        for _ in range(100):
            pending = queue.list_pending()
            if pending:
                queue.deny(pending[0]["id"])
                return
            time.sleep(0.01)

    threading.Thread(target=operator_denies, daemon=True).start()
    with pytest.raises(ApprovalDenied):
        policy.authorize("read_file", {"path": "x"}, CTX)


def test_approval_timeout(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "approvals")
    cfg = config.validate_config({
        "approvals": {"mode": "all", "timeout": 5, "tools": []},
    })
    policy = Policy(cfg, audit=NullAudit(), approvals=queue)
    original = queue.request
    queue.request = lambda *a, **k: original(*a, **{**k, "timeout": 0.3})
    with pytest.raises(ApprovalDenied, match="timed out"):
        policy.authorize("read_file", {"path": "x"}, CTX)


def test_summary_and_matrix():
    cfg = config.validate_config({})
    policy = Policy(cfg)
    summary = policy.summary()
    assert "enabled_tools" in summary and "allowed_roots" in summary
    matrix = policy.access_matrix()
    assert all(len(row) == 4 for row in matrix)
    # Defaults are read-only: shell tools appear in the matrix but disabled.
    assert any(row[0] == "run_command" and not row[3] for row in matrix)
    assert any(row[0] == "read_file" and row[3] for row in matrix)
    shell_on = Policy(config.validate_config({"read_only": False,
                                              "allow_shell": True}))
    assert any(row[0] == "run_command" and row[3]
               for row in shell_on.access_matrix())


def test_toolbox_uses_policy(toolbox):
    with pytest.raises(ToolError):
        toolbox.delete_path(str(toolbox.cfg["allowed_roots"][0]), recursive=True)
    assert "server_info" in toolbox.server_info()
