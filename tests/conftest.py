"""Isolate every test from the real user's home, config and token store."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from mcp_anywhere import config
from mcp_anywhere.audit import NullAudit
from mcp_anywhere.tools import Toolbox

TOKEN = "test-token-abcdefghijklmnopqrstuvwxyz"


@pytest.fixture(scope="session", autouse=True)
def isolated_env(tmp_path_factory):
    root = tmp_path_factory.mktemp("mcpaw-home")
    os.environ["HOME"] = str(root)
    os.environ["MCP_ANYWHERE_HOME"] = str(root / "data")
    os.environ["MCP_ANYWHERE_CONFIG_DIR"] = str(root / "config")
    for key in list(os.environ):
        if key.startswith("MCP_") and key not in (
            "MCP_ANYWHERE_HOME", "MCP_ANYWHERE_CONFIG_DIR"
        ):
            os.environ.pop(key, None)
    os.environ.pop("NGROK_AUTHTOKEN", None)
    yield root


@pytest.fixture
def workspace(tmp_path) -> Path:
    path = tmp_path / "workspace"
    path.mkdir()
    return path


@pytest.fixture
def cfg(workspace) -> dict:
    return config.validate_config({"allowed_roots": [str(workspace)]})


@pytest.fixture
def null_audit() -> NullAudit:
    return NullAudit()


@pytest.fixture
def toolbox(cfg, null_audit) -> Toolbox:
    return Toolbox(cfg, audit=null_audit)
