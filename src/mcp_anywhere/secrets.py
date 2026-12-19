"""Token store: rotation, least-privilege scopes, expiry and verification.

The MCP URL contains the primary token because URL-only clients (ChatGPT
connectors among them) cannot send an ``Authorization`` header. That is a
deliberate, documented trade-off; this module makes the surrounding handling as
safe as practical:

* tokens are 256-bit ``secrets.token_urlsafe(32)`` values;
* verification compares **SHA-256 digests** with :func:`hmac.compare_digest`,
  never the plaintext, so a wrong guess leaks no length/timing information;
* several tokens can be valid at once (graceful rotation, scoped clients);
* new primary tokens carry **exact tool-name scopes** derived from the active
  access policy, never an omnibus wildcard; secondary tokens default to
  ``read``. Group scopes and ``*`` remain available only by explicit request;
* tokens can have an expiry and can be revoked individually;
* the registry is written atomically, ``0600``, inside a ``0700`` directory;
* the legacy plaintext ``token`` file is migrated on first use.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import config
from .capabilities import (
    ALL_TOOLS,
    VALID_SCOPES,
    scope_allows,  # noqa: F401 - public re-export
    scopes_for_tools,
)

ALL_SCOPES = ("read", "write", "exec")
BASELINE_SCOPES: tuple[str, ...] = ("read",)
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,256}$")


class TokenError(ValueError):
    """Invalid token operation. Message is safe to display."""


def _normalise_loaded_scopes(values: Any) -> list[str]:
    """Load scopes from disk, upgrading the removed ``admin`` alias."""
    raw = list(values) if isinstance(values, (list, tuple)) else []
    clean: list[str] = []
    for value in raw:
        scope = str(value).strip().lower()
        if scope == "admin":
            # The old omnibus alias becomes an explicit tool list, not "*".
            clean.extend(ALL_TOOLS)
        elif scope in VALID_SCOPES:
            clean.append(scope)
    return list(dict.fromkeys(clean)) or list(BASELINE_SCOPES)


def default_primary_scopes() -> list[str]:
    """Exact tool scopes for the current server policy.

    Imported lazily to avoid a circular import: :mod:`policy` imports
    :func:`scope_allows` from :mod:`capabilities`, while this module needs the
    policy engine only when it mints a fresh primary token.
    """
    try:
        from .policy import Policy

        cfg = config.load_config(strict=False)
        return scopes_for_tools(Policy(cfg).enabled_tools(["*"]))
    except Exception:  # a broken config must not prevent recovery tooling
        return list(BASELINE_SCOPES)


@dataclass
class TokenRecord:
    id: str
    name: str
    hash: str
    value: str = ""
    scopes: list[str] = field(default_factory=lambda: list(BASELINE_SCOPES))
    created: float = 0.0
    expires: float | None = None
    last_used: float | None = None
    revoked: bool = False
    primary: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "hash": self.hash,
            "value": self.value,
            "scopes": list(self.scopes),
            "created": self.created,
            "expires": self.expires,
            "last_used": self.last_used,
            "revoked": self.revoked,
            "primary": self.primary,
        }

    @classmethod
    def from_dict(cls, data: dict) -> TokenRecord:
        return cls(
            id=str(data.get("id", "")),
            name=str(data.get("name", "token")),
            hash=str(data.get("hash", "")),
            value=str(data.get("value", "")),
            scopes=_normalise_loaded_scopes(data.get("scopes")),
            created=float(data.get("created") or 0),
            expires=data.get("expires"),
            last_used=data.get("last_used"),
            revoked=bool(data.get("revoked")),
            primary=bool(data.get("primary")),
        )

    @property
    def active(self) -> bool:
        return not self.revoked and (self.expires is None or self.expires > time.time())


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_value() -> str:
    return secrets.token_urlsafe(32)


class TokenStore:
    """Thread-safe on-disk token registry."""

    def __init__(self, path: Path | None = None, legacy_path: Path | None = None,
                 primary_scopes: list[str] | None = None):
        self.path = path or config.tokens_path()
        self.legacy_path = legacy_path or config.token_path()
        self.primary_scopes = (self._validate_scopes(primary_scopes)
                               if primary_scopes else None)
        self._lock = threading.RLock()
        self._records: list[TokenRecord] = []
        self._load()

    # -- persistence --------------------------------------------------------
    def _load(self) -> None:
        with self._lock:
            raw = None
            if self.path.exists():
                try:
                    raw = json.loads(self.path.read_text("utf-8"))
                except (OSError, ValueError):
                    raw = None
            if not isinstance(raw, dict) or not isinstance(raw.get("tokens"), list):
                self._records = []
                self._migrate_legacy()
                if self._records:
                    self._save()
                return
            self._records = []
            for item in raw["tokens"]:
                if isinstance(item, dict) and item.get("hash"):
                    self._records.append(TokenRecord.from_dict(item))
            if not any(r.primary and r.active for r in self._records):
                self._migrate_legacy()

    def _fresh_scopes(self) -> list[str]:
        return list(self.primary_scopes or default_primary_scopes())

    def _migrate_legacy(self) -> None:
        """Import the legacy plaintext ``token`` file, or mint a primary."""
        legacy = ""
        try:
            if self.legacy_path.exists():
                legacy = self.legacy_path.read_text("utf-8", errors="replace").strip()
        except OSError:
            legacy = ""
        if legacy and _TOKEN_RE.match(legacy) and not any(
            hmac.compare_digest(r.hash, _digest(legacy)) for r in self._records
        ):
            self._records.insert(0, self._make(
                "primary (migrated)", legacy, self._fresh_scopes(), None, True))
        elif not any(r.primary and r.active for r in self._records):
            self._records.insert(0, self._make(
                "primary", _new_value(), self._fresh_scopes(), None, True))

    def _save(self) -> None:
        payload = {
            "version": 1,
            "scope_model": "exact-tool-names",
            "tokens": [r.to_dict() for r in self._records],
        }
        config.atomic_write_text(
            self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    @staticmethod
    def _make(name: str, value: str, scopes: list[str], ttl: float | None,
              primary: bool) -> TokenRecord:
        now = time.time()
        return TokenRecord(
            id="t_" + secrets.token_hex(6),
            name=name[:64],
            hash=_digest(value),
            value=value,
            scopes=list(scopes),
            created=now,
            expires=now + ttl if ttl else None,
            primary=primary,
        )

    # -- public API ---------------------------------------------------------
    def primary(self) -> TokenRecord:
        with self._lock:
            for record in self._records:
                if record.primary and record.active:
                    return record
            # All primaries expired/revoked: mint a fresh least-privilege one.
            record = self._make("primary", _new_value(), self._fresh_scopes(),
                                None, True)
            self._records.insert(0, record)
            self._save()
            return record

    def primary_value(self) -> str:
        return self.primary().value

    def verify(self, candidate: str) -> TokenRecord | None:
        """Constant-time verification against every active token digest."""
        if not isinstance(candidate, str) or not candidate:
            return None
        candidate_hash = _digest(candidate)
        matched: TokenRecord | None = None
        with self._lock:
            for record in self._records:
                if not record.active:
                    continue
                # Compare all digests: no early exit on a match.
                if hmac.compare_digest(record.hash, candidate_hash):
                    matched = record
            if matched is not None:
                # Persist last_used at most once a minute: verifying happens on
                # every HTTP request and must not hammer the disk.
                now = time.time()
                if now - (matched.last_used or 0) > 60:
                    matched.last_used = now
                    self._save()
        return matched

    def create(self, name: str = "client", scopes: list[str] | None = None,
               ttl_seconds: float | None = None) -> tuple[TokenRecord, str]:
        scopes = self._validate_scopes(scopes or list(BASELINE_SCOPES))
        value = _new_value()
        record = self._make(name, value, scopes, ttl_seconds, False)
        with self._lock:
            self._records.append(record)
            self._save()
        return record, value

    def rotate(self, revoke_others: bool = True,
               scopes: list[str] | None = None) -> tuple[TokenRecord, str]:
        """Replace the primary token; optionally revoke every other token."""
        value = _new_value()
        fresh = self._validate_scopes(scopes or self._fresh_scopes())
        with self._lock:
            if revoke_others:
                for record in self._records:
                    record.revoked = True
            else:
                for record in self._records:
                    if record.primary:
                        record.revoked = True
            record = self._make("primary", value, fresh, None, True)
            self._records.insert(0, record)
            # Keep the file bounded: expired/revoked records older than 30 days go.
            cutoff = time.time() - 30 * 86400
            self._records = [
                r for r in self._records
                if not (r.revoked and (r.created or 0) < cutoff)
            ][:64]
            self._save()
            # Mirror the legacy file so external tooling keeps working.
            try:
                config.atomic_write_text(self.legacy_path, value + "\n")
            except OSError:
                pass
        return record, value

    def set_primary_scopes(self, scopes: list[str]) -> bool:
        """Synchronise the active primary token with the current tool policy."""
        clean = self._validate_scopes(scopes)
        with self._lock:
            record = self.primary()
            if record.scopes == clean:
                return False
            record.scopes = clean
            self._save()
            return True

    def revoke(self, token_id: str) -> bool:
        with self._lock:
            for record in self._records:
                if record.id == token_id:
                    if record.primary:
                        raise TokenError("cannot revoke the primary token; rotate it instead")
                    record.revoked = True
                    self._save()
                    return True
        return False

    def list(self) -> list[TokenRecord]:
        with self._lock:
            return list(self._records)

    @staticmethod
    def _validate_scopes(scopes: list[str]) -> list[str]:
        clean = []
        for scope in scopes:
            scope = str(scope).strip().lower()
            if scope in VALID_SCOPES:
                clean.append(scope)
            else:
                raise TokenError(f"invalid scope: {scope!r}")
        if not clean:
            raise TokenError("at least one scope is required")
        return list(dict.fromkeys(clean))


class StaticTokenStore:
    """In-memory single-token store for tests and ``--token`` overrides.

    Implements the tiny ``verify(candidate) -> TokenRecord | None`` interface the
    auth middleware needs, without touching the on-disk registry. It defaults
    to full access so protocol tests can exercise every enabled tool; production
    tokens come from :class:`TokenStore` and are least-privilege by default.
    """

    def __init__(self, token: str, scopes: list[str] | None = None):
        if not isinstance(token, str) or not token:
            raise TokenError("a static token must be a non-empty string")
        self.record = TokenRecord(
            id="static", name="static", hash=_digest(token), value=token,
            scopes=list(scopes or ["*"]), created=time.time(), primary=True,
        )

    def verify(self, candidate: str) -> TokenRecord | None:
        if not isinstance(candidate, str):
            return None
        if hmac.compare_digest(self.record.hash, _digest(candidate)):
            return self.record
        return None

    def primary(self) -> TokenRecord:
        return self.record

    def primary_value(self) -> str:
        return self.record.value

    def list(self) -> list[TokenRecord]:
        return [self.record]


# ---------------------------------------------------------------------------
# Backwards-compatible module-level helpers
# ---------------------------------------------------------------------------


def get_token(create: bool = True) -> str:
    if not create and not config.tokens_path().exists() and not config.token_path().exists():
        return ""
    return TokenStore().primary_value()


def rotate_token() -> str:
    _, value = TokenStore().rotate()
    return value
