"""Repository-wide policy checks that must pass before any release."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_text_version_and_output_policy() -> None:
    result = subprocess.run(
        [sys.executable, "scripts/check_text.py"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_bootstrap_installers_do_not_render_wordmark() -> None:
    for name in ("install.sh", "install.ps1"):
        text = (ROOT / name).read_text("utf-8")
        assert "#####" not in text
        assert "Show-Banner" not in text
        assert "[BOOTSTRAP]" in text


def test_package_version_is_first_public_release() -> None:
    from mcp_anywhere import __version__

    assert __version__ == "1.0.0"


def test_workflow_actions_are_pinned_to_commit_shas() -> None:
    """Every third-party action must be pinned to a full 40-hex commit SHA."""
    import re

    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows, "no workflow files found"
    for path in workflows:
        text = path.read_text("utf-8")
        refs = re.findall(r"uses:\s+(\S+)@(\S+)", text)
        assert refs, f"{path.name}: no uses: entries"
        for action, ref in refs:
            ref = ref.split()[0].strip("\"'")
            assert re.fullmatch(r"[0-9a-f]{40}", ref), (
                f"{path.name}: {action}@{ref} must be a 40-hex commit SHA"
            )


def test_workflow_checkouts_do_not_persist_credentials() -> None:
    """Checkout steps must not leave the token in .git/config."""
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        lines = path.read_text("utf-8").splitlines()
        for index, line in enumerate(lines):
            if "uses: actions/checkout@" not in line:
                continue
            block = "\n".join(lines[index:index + 4])
            assert "persist-credentials: false" in block, (
                f"{path.name}: checkout at line {index + 1} must set "
                "persist-credentials: false"
            )


def test_workflows_declare_explicit_permissions() -> None:
    """Workflows must not rely on the default token scope."""
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = path.read_text("utf-8")
        assert "\npermissions:" in text, f"{path.name}: missing permissions block"


def test_dependency_review_has_an_enforceable_local_gate() -> None:
    """Native dependency review is optional; the local pip-audit gate is not."""
    text = (ROOT / ".github" / "workflows" / "dependency-review.yml").read_text("utf-8")
    assert "pip-audit" in text
    assert "fail-on-severity: high" in text
    # The gate must not be soft-failed.
    assert "continue-on-error" not in text
