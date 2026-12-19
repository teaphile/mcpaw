import time

import pytest

from mcp_anywhere.capabilities import ALL_TOOLS
from mcp_anywhere.secrets import (
    StaticTokenStore,
    TokenError,
    TokenStore,
    get_token,
    rotate_token,
    scope_allows,
)


def test_store_creates_strong_primary(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    token = store.primary_value()
    assert len(token) >= 32
    assert store.verify(token).primary is True
    assert store.verify("wrong") is None
    assert store.verify("") is None


def test_verification_compares_digests_not_plaintext(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    token = store.primary_value()
    record = store.list()[0]
    assert record.hash != token
    assert len(record.hash) == 64
    assert store.verify(token).id == record.id


def test_rotation_revokes_previous(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    old = store.primary_value()
    _, new = store.rotate()
    assert new != old
    assert store.verify(old) is None
    assert store.verify(new) is not None


def test_scoped_and_expiring_tokens(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    record, value = store.create("reader", ["read"], ttl_seconds=3600)
    assert store.verify(value).id == record.id
    assert record.scopes == ["read"]
    assert record.expires > time.time()
    assert not scope_allows(["read"], "exec")
    assert scope_allows(["read"], "read")
    assert scope_allows(["*"], "exec")
    assert scope_allows(["write_file"], "write", "write_file")


def test_expired_token_is_rejected(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    record, value = store.create("short", ["read"], ttl_seconds=1)
    assert store.verify(value) is not None
    record.expires = time.time() - 1
    assert store.verify(value) is None


def test_revoke_and_cannot_revoke_primary(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    record, value = store.create("client", ["read"])
    assert store.revoke(record.id) is True
    assert store.verify(value) is None
    with pytest.raises(TokenError):
        store.revoke(store.primary().id)
    assert store.revoke("t_missing") is False


def test_invalid_scope_rejected(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    with pytest.raises(TokenError):
        store.create("bad", ["not a valid scope!"])


def test_legacy_token_migration(tmp_path):
    legacy = tmp_path / "token"
    legacy.write_text("legacy-token-value-abcdefghijk\n", "utf-8")
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=legacy)
    assert store.verify("legacy-token-value-abcdefghijk") is not None
    assert (tmp_path / "tokens.json").exists()


def test_legacy_garbage_is_ignored(tmp_path):
    legacy = tmp_path / "token"
    legacy.write_text("short\n", "utf-8")
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=legacy)
    assert len(store.primary_value()) >= 32
    assert store.verify("short") is None


def test_token_registry_permissions(tmp_path):
    import os
    import stat
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    store.primary_value()
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "tokens.json").stat().st_mode) == 0o600


def test_module_helpers(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_ANYWHERE_CONFIG_DIR", str(tmp_path))
    first = get_token()
    assert len(first) >= 32
    assert get_token(create=False) == first
    assert rotate_token() != first


def test_static_store():
    store = StaticTokenStore("a" * 32, ["read"])
    assert store.verify("a" * 32).scopes == ["read"]
    assert store.verify("b" * 32) is None
    with pytest.raises(TokenError):
        StaticTokenStore("")


def test_new_primary_token_has_exact_tool_scopes(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    record = store.primary()
    assert "*" not in record.scopes
    assert all(scope in ALL_TOOLS for scope in record.scopes)
    assert "read_file" in record.scopes


def test_secondary_token_defaults_to_read(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    record, _ = store.create("reader")
    assert record.scopes == ["read"]


def test_removed_admin_scope_is_normalised_to_exact_tools(tmp_path):
    path = tmp_path / "tokens.json"
    path.write_text("""{"version": 1, "tokens": [{"id": "t_old", "name": "old", "hash": "abc", "value": "x", "scopes": ["admin"], "primary": true}]}""", "utf-8")
    store = TokenStore(path=path, legacy_path=tmp_path / "token")
    assert store.primary().scopes == list(ALL_TOOLS)


def test_set_primary_scopes(tmp_path):
    store = TokenStore(path=tmp_path / "tokens.json", legacy_path=tmp_path / "token")
    assert store.set_primary_scopes(["read_file"]) is True
    assert store.primary().scopes == ["read_file"]
    assert store.set_primary_scopes(["read_file"]) is False
