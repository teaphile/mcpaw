import json
import os
import stat

from mcp_anywhere.audit import AuditLogger, NullAudit


def test_jsonl_entries_are_single_line_and_sanitised(tmp_path):
    path = tmp_path / "audit.log"
    audit = AuditLogger(path=path)
    audit.tool_call("read_file", {"path": "/tmp/x\nFAKE LOG ENTRY"}, "ok",
                    duration_ms=3, request_id="abc", actor="static")
    lines = path.read_text("utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event"] == "tool_call"
    assert record["tool"] == "read_file"
    assert "\\n" in record["args"]["path"]
    assert "\n" not in record["args"]["path"]


def test_secrets_are_redacted(tmp_path):
    path = tmp_path / "audit.log"
    audit = AuditLogger(path=path)
    audit.auth("ok", method="path", path="/t/abcdefghijklmnopqrstuvwxyz/mcp")
    audit.security("denied", "invalid_host", detail="Bearer abcdefghijklmnop")
    text = path.read_text()
    assert "abcdefghijklmnopqrstuvwxyz" not in text
    assert "<redacted>" in text


def test_permissions(tmp_path):
    path = tmp_path / "audit.log"
    AuditLogger(path=path).event("startup")
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_rotation(tmp_path):
    path = tmp_path / "audit.log"
    audit = AuditLogger(path=path, max_bytes=1024, backups=2)
    for index in range(60):
        audit.event("tool_call", tool="read_file", detail="x" * 40, index=index)
    assert path.exists()
    assert (tmp_path / "audit.log.1").exists()


def test_disabled_and_null(tmp_path):
    path = tmp_path / "nope.log"
    AuditLogger(path=path, enabled=False).event("x")
    assert not path.exists()
    NullAudit().event("x")


def test_audit_failure_never_raises(tmp_path):
    # Point the log at a path that is actually a directory: os.open must fail
    # without propagating an exception into the tool call.
    blocker = tmp_path / "audit.log"
    blocker.mkdir()
    AuditLogger(path=blocker).event("still works")


def test_hash_chain_links_and_verifies(tmp_path):
    from mcp_anywhere.audit import verify_chain

    path = tmp_path / "audit.log"
    audit = AuditLogger(path=path)
    for index in range(3):
        audit.event("tool_call", tool="read_file", index=index)
    report = verify_chain(path, backups=3)
    assert report["ok"] is True, report
    assert report["records"] == 3
    assert report["first_seq"] == 1 and report["last_seq"] == 3
    assert report["legacy"] == 0


def test_tampering_with_a_record_is_detected(tmp_path):
    from mcp_anywhere.audit import verify_chain

    path = tmp_path / "audit.log"
    audit = AuditLogger(path=path)
    for index in range(3):
        audit.event("tool_call", tool="read_file", index=index)
    lines = path.read_text("utf-8").splitlines()
    record = json.loads(lines[1])
    record["event"] = "tool_call_forged"  # attacker edits a field
    lines[1] = json.dumps(record, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", "utf-8")
    report = verify_chain(path, backups=3)
    assert report["ok"] is False
    assert "hash mismatch" in report["error"]
    assert report["broken_at"] == "audit.log:2"


def test_deleting_a_record_is_detected(tmp_path):
    from mcp_anywhere.audit import verify_chain

    path = tmp_path / "audit.log"
    audit = AuditLogger(path=path)
    for index in range(4):
        audit.event("tool_call", tool="read_file", index=index)
    lines = path.read_text("utf-8").splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n", "utf-8")
    report = verify_chain(path, backups=3)
    assert report["ok"] is False
    assert "sequence gap" in report["error"]


def test_chain_survives_rotation(tmp_path):
    from mcp_anywhere.audit import verify_chain

    path = tmp_path / "audit.log"
    audit = AuditLogger(path=path, max_bytes=1024, backups=3)
    for index in range(80):
        audit.event("tool_call", tool="read_file", detail="x" * 40, index=index)
    assert (tmp_path / "audit.log.1").exists()
    report = verify_chain(path, backups=3)
    assert report["ok"] is True, report
    # Older segments rotated away; the surviving chain must still link.
    assert report["records"] >= 4
    assert report["first_seq"] > 1
    assert report["last_seq"] == 80


def test_legacy_records_before_chain_are_tolerated(tmp_path):
    from mcp_anywhere.audit import verify_chain

    path = tmp_path / "audit.log"
    path.write_text(json.dumps({"ts": "old", "event": "legacy"}) + "\n", "utf-8")
    AuditLogger(path=path).event("startup")
    report = verify_chain(path, backups=3)
    assert report["ok"] is True, report
    assert report["legacy"] == 1
    assert report["records"] == 2  # 1 legacy line + 1 chained record
