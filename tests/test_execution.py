"""Execution backend selection, argv validation and isolation claims."""

from __future__ import annotations

import json
import sys

import pytest

from mcp_anywhere import config, execution
from mcp_anywhere.execution import ExecutionUnavailable, validate_argv
from mcp_anywhere.tools import ToolError
from test_tools import make


def _cfg(**execution_cfg):
    return config.validate_config({"execution": execution_cfg})


# -- backend resolution -------------------------------------------------------

def test_auto_fails_closed_without_bwrap(monkeypatch):
    monkeypatch.setattr(execution, "bwrap_usable", lambda: False)
    with pytest.raises(ExecutionUnavailable, match="bubblewrap"):
        execution.resolve_backend("auto", _cfg())


def test_auto_selects_bwrap_when_usable(monkeypatch):
    monkeypatch.setattr(execution, "bwrap_usable", lambda: True)
    assert execution.resolve_backend("auto", _cfg()) == "bwrap"


def test_bwrap_request_requires_usable_binary(monkeypatch):
    monkeypatch.setattr(execution, "bwrap_usable", lambda: False)
    with pytest.raises(ExecutionUnavailable, match="not usable"):
        execution.resolve_backend("bwrap", _cfg())


def test_unsafe_direct_requires_explicit_opt_in():
    with pytest.raises(ExecutionUnavailable, match="allow_unsafe"):
        execution.resolve_backend("unsafe-direct", _cfg(allow_unsafe=False))
    assert (execution.resolve_backend(
        "unsafe-direct", _cfg(allow_unsafe=True)) == "unsafe-direct")


def test_unknown_backend_rejected():
    with pytest.raises(ExecutionUnavailable, match="unknown"):
        execution.resolve_backend("firecracker", _cfg())


# -- planning -----------------------------------------------------------------

def test_plan_argv_unsafe_is_direct_and_shell_free():
    cfg = _cfg(backend="unsafe-direct", allow_unsafe=True)
    plan = execution.plan_argv(["echo", "hi"], cfg, "/tmp", [], [])
    assert plan.argv == ["echo", "hi"]
    assert plan.shell is False
    assert plan.backend == "unsafe-direct"
    assert plan.isolated is False


def test_plan_command_unsafe_keeps_legacy_shell():
    cfg = _cfg(backend="unsafe-direct", allow_unsafe=True)
    plan = execution.plan_command("echo hi", cfg, "/tmp", [], [])
    assert plan.argv == ["echo hi"]
    assert plan.shell is True
    assert plan.isolated is False


def test_plan_argv_bwrap_wraps_with_namespace_flags(monkeypatch, tmp_path):
    monkeypatch.setattr(execution, "bwrap_usable", lambda: True)
    cfg = _cfg(backend="bwrap")
    denied = tmp_path / "secret"
    denied.mkdir()
    plan = execution.plan_argv(["echo", "hi"], cfg, tmp_path,
                               [str(tmp_path)], [str(denied)])
    assert plan.shell is False and plan.isolated is True
    assert plan.argv[0] == "bwrap"
    joined = " ".join(plan.argv)
    assert "--ro-bind / /" in joined
    assert "--unshare-all" in joined
    assert "--die-with-parent" in joined
    bind_at = plan.argv.index("--bind")
    assert plan.argv[bind_at + 1] == str(tmp_path)
    # denied root is shadowed AFTER the writable bind
    assert bind_at < plan.argv.index(str(denied))
    assert plan.argv[plan.argv.index("--tmpfs", bind_at) + 1] == str(denied)
    assert plan.argv[-3:] == ["--", "echo", "hi"]


# -- argv validation ----------------------------------------------------------

def test_validate_argv_rejects_bad_shapes():
    cfg = _cfg()
    with pytest.raises(ValueError):
        validate_argv("echo hi", cfg)
    with pytest.raises(ValueError):
        validate_argv([], cfg)
    with pytest.raises(ValueError):
        validate_argv(["ok", 42], cfg)
    with pytest.raises(ValueError):
        validate_argv(["a\x00b"], cfg)
    with pytest.raises(ValueError):
        validate_argv(["a\nb"], cfg)
    with pytest.raises(ValueError):
        validate_argv(["x"] * 65, cfg)
    assert validate_argv(["echo", "ok"], cfg) == ["echo", "ok"]


# -- toolbox integration ------------------------------------------------------

def test_run_argv_passes_arguments_verbatim(tmp_path):
    box = make(tmp_path)
    result = json.loads(box.run_argv(
        [sys.executable, "-c",
         "import sys; print(repr(sys.argv[1:]))",
         "a*b", "$HOME", "x;y"]))
    assert result["exit_code"] == 0
    # No shell: no globbing, no expansion, no interpretation.
    assert result["stdout"].strip() == "['a*b', '$HOME', 'x;y']"
    assert result["backend"] == "unsafe-direct"
    assert result["isolated"] is False


def test_run_argv_applies_command_denylist(tmp_path):
    box = make(tmp_path)
    with pytest.raises(ToolError):
        box.run_argv(["rm", "-rf", "/"])


def test_run_argv_fails_closed_when_auto_unavailable(tmp_path, monkeypatch):
    # Host-independent: stub the probe so this tests fail-closed logic, not
    # whether this machine happens to have bubblewrap (CI runners do).
    monkeypatch.setattr(execution, "bwrap_usable", lambda: False)
    box = make(tmp_path, execution={"backend": "auto", "allow_unsafe": False})
    with pytest.raises(ToolError) as exc:
        box.run_argv([sys.executable, "-c", "print(1)"])
    assert exc.value.code == "backend_unavailable"


def test_run_command_fails_closed_when_auto_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(execution, "bwrap_usable", lambda: False)
    box = make(tmp_path, execution={"backend": "auto", "allow_unsafe": False})
    with pytest.raises(ToolError) as exc:
        box.run_command(f"{sys.executable} -c \"print(1)\"")
    assert exc.value.code == "backend_unavailable"


def test_unsafe_backend_not_reachable_without_opt_in(tmp_path):
    box = make(tmp_path, execution={"backend": "unsafe-direct",
                                    "allow_unsafe": False})
    with pytest.raises(ToolError) as exc:
        box.run_argv([sys.executable, "-c", "print(1)"])
    assert exc.value.code == "backend_unavailable"


def test_run_argv_enforces_cwd_jail(tmp_path):
    box = make(tmp_path)
    with pytest.raises(ToolError):
        box.run_argv([sys.executable, "-c", "print(1)"],
                     cwd="/definitely/outside/jail")


def test_run_argv_rejects_bad_arguments(tmp_path):
    box = make(tmp_path)
    with pytest.raises(ToolError) as exc:
        box.run_argv("echo")
    assert exc.value.code == "bad_arguments"


@pytest.mark.skipif(not execution.bwrap_usable(),
                    reason="bubblewrap unavailable or unusable here")
def test_real_bwrap_isolation_end_to_end(tmp_path):
    box = make(tmp_path, execution={"backend": "auto", "allow_unsafe": False})
    result = json.loads(box.run_argv(["echo", "isolated"]))
    assert result["exit_code"] == 0
    assert result["stdout"].strip() == "isolated"
    assert result["backend"] == "bwrap"
    assert result["isolated"] is True
    # /etc is read-only inside the sandbox: a write attempt must fail.
    probe = json.loads(box.run_argv(
        ["sh", "-c", "touch /etc/mcpaw-probe 2>/dev/null || echo blocked"]))
    assert "blocked" in probe["stdout"]
