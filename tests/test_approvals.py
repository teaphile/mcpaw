import threading
import time

import pytest

from mcp_anywhere.approvals import ApprovalError, ApprovalQueue


def test_pending_lifecycle(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    assert queue.list_pending() == []

    def operator():
        for _ in range(100):
            pending = queue.list_pending()
            if pending:
                queue.approve(pending[0]["id"], by="test")
                return
            time.sleep(0.01)

    threading.Thread(target=operator, daemon=True).start()
    assert queue.request("write_file", {"path": "/tmp/x"}, timeout=2) is True
    assert queue.list_pending() == []


def test_denial(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")

    def operator():
        for _ in range(100):
            pending = queue.list_pending()
            if pending:
                queue.deny(pending[0]["id"])
                return
            time.sleep(0.01)

    threading.Thread(target=operator, daemon=True).start()
    with pytest.raises(ApprovalError):
        queue.request("run_command", {"command": "echo"}, timeout=2)


def test_timeout(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    with pytest.raises(ApprovalError, match="timed out"):
        queue.request("read_file", {}, timeout=0.3)
    assert queue.list_pending() == []


def test_invalid_ids_rejected(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    with pytest.raises(ValueError):
        queue.approve("../escape")
    with pytest.raises(ValueError):
        queue.decide("valid_id", "maybe")
    assert queue.approve("nonexistent") is False


def test_deny_all_pending(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    for tool in ("read_file", "write_file"):
        config_path = queue.pending / f"{tool}.json"
        queue._write(config_path, {"id": tool, "tool": tool,
                                   "expires": time.time() + 60, "args": {}})
    assert len(queue.list_pending()) == 2
    assert queue.deny_all_pending() == 2


def test_cleanup(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    old = queue.decisions / "old.json"
    queue._write(old, {"id": "old"})
    import os
    os.utime(old, (time.time() - 1000000, time.time() - 1000000))
    assert queue.cleanup() == 1


def test_digest_binds_exact_operation():
    from mcp_anywhere.approvals import approval_digest

    base = approval_digest("write_file", {"path": "/a", "content": "x"})
    # Key order must not matter.
    assert base == approval_digest("write_file", {"content": "x", "path": "/a"})
    # Any argument or tool change produces a different digest.
    assert base != approval_digest("write_file", {"path": "/a", "content": "y"})
    assert base != approval_digest("write_file", {"path": "/b", "content": "x"})
    assert base != approval_digest("read_file", {"path": "/a", "content": "x"})


def test_decision_is_one_time_and_consumed(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    seen = {}

    def operator():
        for _ in range(200):
            pending = queue.list_pending()
            if pending:
                seen["id"] = pending[0]["id"]
                assert queue.approve(pending[0]["id"], by="test")
                # O_EXCL: a second decision can never be written.
                assert queue.approve(pending[0]["id"], by="evil") is False
                return
            time.sleep(0.01)

    threading.Thread(target=operator, daemon=True).start()
    assert queue.request("write_file", {"path": "/tmp/x"}, timeout=3) is True
    # The decision was consumed: nothing left that could approve a replay.
    assert list(queue.decisions.glob("*.json")) == []
    assert queue.list_pending() == []


def test_changed_arguments_reject_the_decision(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    captured = {}

    def requester():
        try:
            captured["result"] = queue.request(
                "write_file", {"path": "/safe"}, timeout=3,
                request_id="r1", token_id="tok", session_id="sess")
        except ApprovalError as exc:
            captured["error"] = str(exc)

    threading.Thread(target=requester, daemon=True).start()
    for _ in range(200):
        pending = queue.list_pending()
        if pending:
            captured["pending"] = pending[0]
            break
        time.sleep(0.01)
    assert captured.get("pending"), "pending request was not written"
    # Identity fields are bound into the pending record.
    assert captured["pending"]["token_id"] == "tok"
    assert captured["pending"]["session_id"] == "sess"
    assert captured["pending"]["request_id"] == "r1"
    assert captured["pending"]["digest"]

    # Forge a decision whose digest does not match the waiting request.
    decision = queue.decisions / f"{captured['pending']['id']}.json"
    queue._write(decision, {"id": captured["pending"]["id"],
                            "decision": "approve", "by": "evil",
                            "digest": "0" * 64})
    for _ in range(200):
        if "result" in captured or "error" in captured:
            break
        time.sleep(0.01)
    assert "result" not in captured, "forged decision must not approve"
    assert "did not match" in captured.get("error", "")


def test_revocation_unblocks_the_waiter(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    captured = {}

    def requester():
        try:
            captured["result"] = queue.request("write_file", {}, timeout=5)
        except ApprovalError as exc:
            captured["error"] = str(exc)

    threading.Thread(target=requester, daemon=True).start()
    approval_id = ""
    for _ in range(200):
        pending = queue.list_pending()
        if pending:
            approval_id = pending[0]["id"]
            break
        time.sleep(0.01)
    assert approval_id
    assert queue.revoke(approval_id) is True
    for _ in range(200):
        if "result" in captured or "error" in captured:
            break
        time.sleep(0.01)
    assert "result" not in captured, "revoked request must not approve"
    assert "revoked" in captured.get("error", "")
    # A late decision for a revoked id is impossible: no pending file.
    assert queue.approve(approval_id) is False


def test_expired_pending_cannot_be_decided(tmp_path):
    queue = ApprovalQueue(base=tmp_path / "a")
    stale = queue.pending / "a_expired.json"
    queue._write(stale, {"id": "a_expired", "tool": "write_file",
                         "digest": "x", "expires": time.time() - 1})
    assert queue.decide("a_expired", "approve") is False
    assert not stale.exists()
