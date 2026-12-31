"""VedaX P5-1 — ARU device identity for the read-only MCP gateway.

An MCP client (the ARU iOS app) is *not* a browser session: it must never reuse
the Telegram ``initData`` proof or an OWNER cookie. It gets its own principal:

* an OWNER-issued, short-TTL, single-use pairing code is exchanged once for a
  device token (``pair_device``);
* only the SHA-256 of the token is stored, the plaintext is returned exactly
  once at issuance/rotation time;
* every call re-checks ``expires_at`` / ``revoked_at`` *and* that the bound
  VedaX user is still active (the client never reports its own user id);
* the bound ``user_id`` comes from the pairing code row, not from the request.

Storage is one SQLite file beside the dashboard state DB (same directory
convention as ``vedax_state``), with a separate table pair so no migration of
``state.sqlite3`` is needed and the MCP surface can be dropped without touching it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable

from vedax_sqlite import open_sqlite

SCOPE_READ = "mcp.read"
DEFAULT_SCOPES = (SCOPE_READ,)

#: Capability every shared read projection (matrix 01-09) additionally needs.
#: It is the same ``agent.tools.read`` bit the dashboard Ops GET surface uses
#: (min_role ADMIN), so a paired VIEWER holds a device but can call no tool.
MCP_READ_CAPABILITY = "agent.tools.read"

#: A pairing code lives minutes, not days: it is typed once on the phone.
PAIRING_TTL_SEC = 600.0
#: Device token lifetime; rotation is cheap and revoke is immediate. 30 days
#: keeps a lost phone out of service within one month even if nobody revokes
#: it, while the bound-user re-check on every call still cuts access at once.
DEVICE_TTL_SEC = 30 * 24 * 3600.0

#: Roles that may hold a read-only MCP device. PENDING/BANNED/REVOKED/DENIED and
#: a missing row are all refused — the dashboard grants PENDING no read scopes.
ACTIVE_ROLES = frozenset({"OWNER", "ADMIN", "VIEWER"})

_MCP_DB_NAME = "mcp-devices.sqlite3"
_DEFAULT_DIR = os.environ.get("VC_DATA", ".local")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS aru_devices (
    device_id TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    user_id INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL DEFAULT 'mcp.read',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked_at REAL,
    last_seen_at REAL
);
CREATE INDEX IF NOT EXISTS idx_aru_devices_user ON aru_devices(user_id, revoked_at);
CREATE TABLE IF NOT EXISTS aru_pairing_codes (
    code_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    scopes TEXT NOT NULL DEFAULT 'mcp.read',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    consumed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_aru_pairing_exp ON aru_pairing_codes(expires_at);
"""


class McpAuthError(RuntimeError):
    """Refusal from the device identity layer.

    ``code`` is a stable, non-secret reason. ``str(exc)`` therefore never
    carries the presented token, a path or a traceback.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = str(code or "unauthorized")
        self.detail = str(detail or "")
        super().__init__(self.code)


def hash_token(token: str) -> str:
    """SHA-256 of a high-entropy random token (no salt needed, no brute force)."""
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def default_mcp_db_path() -> str:
    env_p = (os.environ.get("VEDAX_MCP_DB") or "").strip()
    if env_p:
        return env_p
    base = _default_dir()
    return os.path.join(base, _MCP_DB_NAME)


def default_state_db_path() -> str:
    try:
        import vedax_state  # noqa: PLC0415 - optional at import time

        path = str(vedax_state.default_state_db_path() or "")
        if path and path != ":memory:":
            return path
    except Exception:  # noqa: BLE001 - fall through to the shared convention
        pass
    return os.path.join(_default_dir(), "state.sqlite3")


def _default_dir() -> str:
    try:
        import vedax_state  # noqa: PLC0415 - optional at import time

        path = str(vedax_state.default_state_db_path() or "")
        if path and path != ":memory:":
            return os.path.dirname(os.path.abspath(path))
    except Exception:  # noqa: BLE001 - fall through to the instance directory
        pass
    return _DEFAULT_DIR


def _parse_scopes(value: Any) -> list[str]:
    """Row reads never backfill defaults: an explicitly blanked ``scopes``
    column must fail closed (QA-P51 NOTE-6). Issuance paths already pass
    ``scope_text or SCOPE_READ``, so a fresh device still receives ``mcp.read``."""
    return [part for part in str(value or "").replace(",", " ").split() if part]


def _default_owner_resolver() -> int | None:
    """Canonical OWNER user id, resolved by the shared capability registry.

    Imported lazily so this module stays importable in isolation; any failure
    means "not configured", which the OWNER gate treats as fail-closed.
    """
    try:
        import vedax_capabilities  # noqa: PLC0415 - optional at import time

        return vedax_capabilities.resolve_owner_id()
    except Exception:  # noqa: BLE001 - unavailable resolver == unconfigured
        return None


class DeviceStore:
    """SQLite-backed device principal store (single writer per call, WAL)."""

    def __init__(
        self,
        db_path: str | None = None,
        *,
        state_db_path: str | None = None,
        clock: Callable[[], float] | None = None,
        owner_resolver: Callable[[], int | None] | None = None,
    ) -> None:
        self.db_path = db_path or default_mcp_db_path()
        self.state_db_path = state_db_path or default_state_db_path()
        self._clock = clock or time.time
        # One canonical OWNER authority (the same resolver the dashboard and
        # OpsService use). Unconfigured -> None -> OWNER gate fails closed.
        self._owner_resolver = owner_resolver or _default_owner_resolver
        self._lock = threading.Lock()
        self._ready = False

    # -- storage ----------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        try:
            return open_sqlite(
                self.db_path,
                timeout=5.0,
                busy_timeout_ms=5000,
                isolation_level=None,
                wal=True,
                synchronous="FULL",
                ensure_dir=True,
                chmod_600=True,
            )
        except (OSError, sqlite3.Error) as exc:
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc

    def _ensure(self) -> None:
        if self._ready:
            return
        with self._lock:
            if self._ready:
                return
            con = self._connect()
            try:
                con.executescript(_SCHEMA)
            except sqlite3.Error as exc:
                raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
            finally:
                con.close()
            self._ready = True

    @staticmethod
    def _rollback(con: sqlite3.Connection) -> None:
        try:
            con.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    # -- user binding -----------------------------------------------------

    def _connect_state_ro(self) -> sqlite3.Connection:
        """One read-only state.sqlite3 connection; never creates or migrates it."""
        path = os.path.abspath(self.state_db_path)
        if not os.path.isfile(path):
            # Never let sqlite create a stray empty state DB just to answer.
            raise McpAuthError("auth_store_unavailable", "state_db_missing")
        # mode=ro keeps a read-only gateway read-only even if the state DB is
        # writable: no implicit journal/WAL creation, no DDL, no stray file.
        try:
            uri = pathlib.Path(path).as_uri() + "?mode=ro"
            # isolation_level=None: no implicit transaction, so the capability
            # evaluator can open its own explicit read transaction (SEC-P51-F03).
            con = sqlite3.connect(uri, timeout=5.0, uri=True, isolation_level=None)
        except sqlite3.Error as exc:
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        con.row_factory = sqlite3.Row
        return con

    def _preflight_state_db(self) -> None:
        """Read-only RBAC probe before consuming a pairing code.

        A broken/absent role store must answer the same way regardless of
        whether the presented code exists, so the 401/503 split cannot be used
        as a code oracle (SEC-P51-005). The probe touches every column the
        downstream role query reads, so a partially damaged table is caught
        before the code lookup instead of only on the matching branch
        (SEC-P51-F05).
        """
        con = self._connect_state_ro()
        try:
            con.execute(
                "SELECT user_id, role, banned FROM user_roles LIMIT 1"
            ).fetchone()
        except sqlite3.Error as exc:
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()

    def _role_row(self, user_id: Any) -> sqlite3.Row | None:
        """The bound user's RBAC row, read-only and fail-closed."""
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return None
        con = self._connect_state_ro()
        try:
            row = con.execute(
                "SELECT role, banned FROM user_roles WHERE user_id = ?", (uid,)
            ).fetchone()
        except sqlite3.Error as exc:
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()
        return row

    def _user_active(self, user_id: Any) -> bool:
        """Live re-check of the bound VedaX user, read-only, fail-closed."""
        row = self._role_row(user_id)
        if row is None:
            return False
        if int(row["banned"] or 0) == 1:
            return False
        return str(row["role"] or "").upper() in ACTIVE_ROLES

    @staticmethod
    def _role_from_grants(base_role: str, rows, ts: float) -> str:
        """Recompute the live role from ``role_grants`` without the OWNER shortcut.

        Same rules as ``vedax_capabilities.live_role`` but a MCP device has no
        dashboard session JTI, so ``session_only`` grants never apply.
        """
        role = str(base_role or "").upper()
        if role == "OWNER":
            return role
        active_admin = False
        had_admin_grant = False
        for row in rows:
            if str(row["role"] or "").upper() != "ADMIN":
                continue
            had_admin_grant = True
            gtype = str(row["grant_type"] or "")
            exp = row["expires_at"]
            if gtype == "permanent":
                active_admin = True
            elif gtype == "temporary" and (exp is None or float(exp) > ts):
                active_admin = True
        if active_admin:
            return "ADMIN"
        if role == "ADMIN" and had_admin_grant:
            return "VIEWER"
        return role

    def live_capabilities(self, user_id: Any, *, now: float | None = None) -> frozenset[str]:
        """Effective capabilities of the bound user, read-only and fail-closed.

        Reuses the ``vedax_capabilities`` pure rules/constants over a single
        ``mode=ro`` connection (never ``live_effective()``/``_connect()``: those
        open a writable WAL DB and short-circuit the canonical OWNER). The user
        row itself must still be active, and a missing/incomplete RBAC schema
        raises instead of silently granting.
        """
        try:
            import vedax_capabilities as caps  # noqa: PLC0415 - optional import
        except Exception as exc:  # noqa: BLE001 - no rules means fail closed
            raise McpAuthError("auth_store_unavailable", "capability_rules") from exc
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return frozenset()
        ts = float(self._clock() if now is None else now)
        con = self._connect_state_ro()
        try:
            # One explicit read transaction over role + grants + capabilities +
            # denies: the four SELECTs must observe a single committed snapshot.
            # Without it a demotion (revoke grant + lower the base row) can be
            # read half-old/half-new and resurrect ADMIN (SEC-P51-F03).
            con.execute("BEGIN")
            try:
                urow = con.execute(
                    "SELECT role, banned FROM user_roles WHERE user_id = ?", (uid,)
                ).fetchone()
                if urow is None:
                    return frozenset()
                base_role = str(urow["role"] or "").upper()
                if int(urow["banned"] or 0) == 1 or base_role in caps.BLOCKED_ROLES:
                    return frozenset()
                grant_rows = con.execute(
                    "SELECT role, grant_type, expires_at FROM role_grants"
                    " WHERE user_id = ? AND revoked_at IS NULL", (uid,)
                ).fetchall()
                cap_rows = con.execute(
                    "SELECT capability, expires_at FROM user_capabilities"
                    " WHERE user_id = ?", (uid,)
                ).fetchall()
                deny_rows = con.execute(
                    "SELECT capability FROM user_capability_denies WHERE user_id = ?",
                    (uid,),
                ).fetchall()
            finally:
                try:
                    con.execute("COMMIT")  # read-only: releases the snapshot
                except sqlite3.Error:
                    pass
        except sqlite3.Error as exc:
            # Missing table / corrupt DB: deny, never fall back to a grant.
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()
        role = self._role_from_grants(base_role, grant_rows, ts)
        effective = set(caps.defaults_for(role))
        for row in cap_rows:
            cap = str(row["capability"] or "")
            exp = row["expires_at"]
            if cap in caps.CATALOG and (exp is None or float(exp) > ts):
                effective.add(cap)
        effective -= {str(row["capability"] or "") for row in deny_rows}
        effective &= caps.ceiling(role)
        changed = True
        while changed:
            changed = False
            for cap in list(effective):
                if any(dep not in effective for dep in caps.DEPENDENCIES.get(cap, ())):
                    effective.discard(cap)
                    changed = True
        return frozenset(effective)

    def has_capability(self, user_id: Any, capability: str,
                       *, now: float | None = None) -> bool:
        return str(capability) in self.live_capabilities(user_id, now=now)

    def is_live_owner(self, user_id: Any) -> bool:
        """OWNER gate for the restricted tools (10-14), read-only, fail-closed.

        Two independent checks at call time: the bound user id must equal the
        *canonical* OWNER resolved by ``vedax_capabilities.resolve_owner_id``
        (unconfigured -> deny), and the ``user_roles`` row must still say OWNER
        and not be banned. A device paired while OWNER that was later demoted,
        banned or never matched the configured owner is refused on the very
        next call. An unreadable store raises so the caller can deny without
        inventing a verdict.
        """
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return False
        try:
            configured = self._owner_resolver()
        except Exception:  # noqa: BLE001 - a broken resolver is "unconfigured"
            configured = None
        if configured is None:
            return False
        try:
            if int(configured) != uid:
                return False
        except (TypeError, ValueError):
            return False
        row = self._role_row(uid)
        if row is None:
            return False
        if int(row["banned"] or 0) == 1:
            return False
        return str(row["role"] or "").upper() == "OWNER"

    # -- issuance ---------------------------------------------------------

    def create_pairing_code(
        self,
        user_id: int,
        *,
        label: str = "",
        ttl: float = PAIRING_TTL_SEC,
        scopes: tuple[str, ...] = DEFAULT_SCOPES,
    ) -> dict[str, Any]:
        """Mint a single-use pairing code; the plaintext is returned once."""
        if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
            raise McpAuthError("user_invalid")
        if not self._user_active(user_id):
            raise McpAuthError("user_inactive")
        now = float(self._clock())
        ttl_s = max(30.0, min(float(ttl), 3600.0))
        code = "vpair_" + secrets.token_urlsafe(24)
        scope_text = " ".join(dict.fromkeys(str(s) for s in scopes if str(s).strip()))
        self._ensure()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                "INSERT INTO aru_pairing_codes"
                " (code_hash, user_id, label, scopes, created_at, expires_at, consumed_at)"
                " VALUES (?,?,?,?,?,?,NULL)",
                (hash_token(code), int(user_id), str(label or "")[:80],
                 scope_text or SCOPE_READ, now, now + ttl_s),
            )
            con.execute("DELETE FROM aru_pairing_codes WHERE expires_at < ?", (now - 86400.0,))
            con.execute("COMMIT")
        except sqlite3.Error as exc:
            self._rollback(con)
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()
        return {
            "pairing_code": code,
            "user_id": int(user_id),
            "scopes": _parse_scopes(scope_text or SCOPE_READ),
            "expires_at": now + ttl_s,
        }

    def pair_device(
        self,
        pairing_code: str,
        *,
        device_label: str = "",
        ttl: float = DEVICE_TTL_SEC,
    ) -> dict[str, Any]:
        """Consume a pairing code exactly once and issue a device token."""
        if not isinstance(pairing_code, str) or not pairing_code.strip():
            raise McpAuthError("pairing_invalid")
        # The role store must be usable *before* the code is looked up: a broken
        # state DB then always answers 503, never a code-dependent 401/503.
        self._preflight_state_db()
        digest = hash_token(pairing_code.strip())
        now = float(self._clock())
        ttl_s = max(60.0, float(ttl))
        self._ensure()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT code_hash, user_id, label, scopes, expires_at, consumed_at"
                " FROM aru_pairing_codes WHERE code_hash = ?",
                (digest,),
            ).fetchone()
            if row is None or not hmac.compare_digest(str(row["code_hash"]), digest):
                raise McpAuthError("pairing_invalid")
            if row["consumed_at"] is not None:
                raise McpAuthError("pairing_invalid")
            if float(row["expires_at"]) <= now:
                raise McpAuthError("pairing_expired")
            user_id = int(row["user_id"])
            if not self._user_active(user_id):
                raise McpAuthError("user_inactive")
            claimed = con.execute(
                "UPDATE aru_pairing_codes SET consumed_at = ?"
                " WHERE code_hash = ? AND consumed_at IS NULL",
                (now, digest),
            )
            if claimed.rowcount != 1:
                raise McpAuthError("pairing_invalid")
            device_id = "aru_" + secrets.token_hex(8)
            token = "vmcp_" + secrets.token_urlsafe(32)
            label = str(device_label or row["label"] or "")[:80]
            scopes = _parse_scopes(row["scopes"])
            expires_at = now + ttl_s
            con.execute(
                "INSERT INTO aru_devices"
                " (device_id, label, user_id, token_hash, scopes, created_at,"
                "  expires_at, revoked_at, last_seen_at)"
                " VALUES (?,?,?,?,?,?,?,NULL,NULL)",
                (device_id, label, user_id, hash_token(token),
                 " ".join(scopes), now, expires_at),
            )
            con.execute("COMMIT")
        except McpAuthError:
            self._rollback(con)
            raise
        except sqlite3.Error as exc:
            self._rollback(con)
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()
        return {
            "device_id": device_id,
            "token": token,
            "user_id": user_id,
            "label": label,
            "scopes": scopes,
            "expires_at": expires_at,
        }

    # -- use --------------------------------------------------------------

    def record_audit(
        self,
        *,
        event_type: str,
        actor_user_id: int = 0,
        target_user_id: int = 0,
        detail: dict[str, Any] | None = None,
    ) -> None:
        """Append one row to the shared ``role_audit_log`` in state.sqlite3.

        Same audit surface as the dashboard (vedax_state role audit). Fixed,
        already-safe field set only: callers must never pass token, pairing
        code or raw argument values. A failing audit write is swallowed here
        so a read-only query never dies on it; the field filter mirrors the
        state-store audit scrub (secret-ish keys dropped, strings truncated).
        """
        safe: dict[str, Any] = {}
        for key, value in (detail or {}).items():
            ks = str(key)[:48]
            if any(s in ks.lower() for s in ("token", "secret", "cookie",
                                             "key", "password", "challenge")):
                continue
            if isinstance(value, (int, float, bool)) or value is None:
                safe[ks] = value
            elif isinstance(value, (list, tuple)):
                # Lists (arg_names etc.) stay JSON lists instead of being
                # repr-stringified into the row (reverify NOTE); every string
                # element is masked/truncated so a stray secret cannot ride
                # along inside a list.
                import vedax_redact  # noqa: PLC0415 - leaf module, no cycle

                safe[ks] = [
                    vedax_redact.redact_text(str(v))[:64] for v in list(value)[:32]
                ]
            else:
                safe[ks] = str(value)[:180]
        try:
            state_path = os.path.abspath(self.state_db_path)
            if not os.path.isfile(state_path):
                # Never let sqlite create a stray empty state DB just to
                # record an audit row (QA B3-1, same guard as _role_row).
                return
            con = sqlite3.connect(state_path, timeout=5.0)
            try:
                con.execute(
                    "INSERT INTO role_audit_log"
                    " (audit_id, ts, actor_user_id, target_user_id, event_type,"
                    "  grant_id, request_id, detail_json)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    ("aud_" + secrets.token_urlsafe(12), float(self._clock()),
                     int(actor_user_id or 0), int(target_user_id or 0),
                     str(event_type)[:64], "", "",
                     json.dumps(safe, ensure_ascii=False, default=str)),
                )
                con.commit()
            finally:
                con.close()
        except Exception:  # noqa: BLE001 - audit must never break the request
            pass

    def authenticate(self, token: str) -> dict[str, Any]:
        """Bearer token -> device principal, or McpAuthError. No token echoed."""
        if not isinstance(token, str) or not 8 <= len(token) <= 512:
            raise McpAuthError("unauthorized")
        digest = hash_token(token)
        now = float(self._clock())
        self._ensure()
        con = self._connect()
        try:
            row = con.execute(
                "SELECT device_id, label, user_id, token_hash, scopes, created_at,"
                " expires_at, revoked_at, last_seen_at"
                " FROM aru_devices WHERE token_hash = ?",
                (digest,),
            ).fetchone()
            if row is None or not hmac.compare_digest(str(row["token_hash"]), digest):
                raise McpAuthError("unauthorized")
            if row["revoked_at"] is not None:
                raise McpAuthError("revoked")
            if float(row["expires_at"]) <= now:
                raise McpAuthError("expired")
            scopes = _parse_scopes(row["scopes"])
            if SCOPE_READ not in scopes:
                raise McpAuthError("scope_denied")
            user_id = int(row["user_id"])
            if not self._user_active(user_id):
                raise McpAuthError("user_inactive")
            last = row["last_seen_at"]
            try:
                # Throttled: one write per device per minute keeps WAL tiny.
                con.execute(
                    "UPDATE aru_devices SET last_seen_at = ?"
                    " WHERE device_id = ? AND (last_seen_at IS NULL OR last_seen_at < ?)",
                    (now, str(row["device_id"]), now - 60.0),
                )
            except sqlite3.Error:
                pass
            return {
                "device_id": str(row["device_id"]),
                "label": str(row["label"] or ""),
                "user_id": user_id,
                "scopes": scopes,
                "created_at": float(row["created_at"]),
                "expires_at": float(row["expires_at"]),
                "last_seen_at": last,
            }
        except McpAuthError:
            raise
        except sqlite3.Error as exc:
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()

    def revoke(self, device_id: str) -> bool:
        if not isinstance(device_id, str) or not device_id.strip():
            return False
        self._ensure()
        con = self._connect()
        try:
            cur = con.execute(
                "UPDATE aru_devices SET revoked_at = ?"
                " WHERE device_id = ? AND revoked_at IS NULL",
                (float(self._clock()), device_id.strip()),
            )
            return int(cur.rowcount or 0) == 1
        except sqlite3.Error as exc:
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()

    def rotate(self, device_id: str, *, ttl: float = DEVICE_TTL_SEC) -> dict[str, Any]:
        """Issue a fresh token for an existing device; the old one dies at once."""
        if not isinstance(device_id, str) or not device_id.strip():
            raise McpAuthError("device_unknown")
        now = float(self._clock())
        self._ensure()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT device_id, label, user_id, scopes, expires_at, revoked_at"
                " FROM aru_devices WHERE device_id = ?",
                (device_id.strip(),),
            ).fetchone()
            if row is None:
                raise McpAuthError("device_unknown")
            if row["revoked_at"] is not None:
                raise McpAuthError("revoked")
            if float(row["expires_at"]) <= now:
                raise McpAuthError("expired")
            if not self._user_active(int(row["user_id"])):
                raise McpAuthError("user_inactive")
            token = "vmcp_" + secrets.token_urlsafe(32)
            expires_at = now + max(60.0, float(ttl))
            cur = con.execute(
                "UPDATE aru_devices SET token_hash = ?, expires_at = ?"
                " WHERE device_id = ? AND revoked_at IS NULL",
                (hash_token(token), expires_at, str(row["device_id"])),
            )
            if cur.rowcount != 1:
                raise McpAuthError("revoked")
            con.execute("COMMIT")
        except McpAuthError:
            self._rollback(con)
            raise
        except sqlite3.Error as exc:
            self._rollback(con)
            raise McpAuthError("auth_store_unavailable", type(exc).__name__) from exc
        finally:
            con.close()
        return {
            "device_id": str(row["device_id"]),
            "token": token,
            "user_id": int(row["user_id"]),
            "label": str(row["label"] or ""),
            "scopes": _parse_scopes(row["scopes"]),
            "expires_at": expires_at,
        }


_STORE_LOCK = threading.Lock()
_STORE: DeviceStore | None = None


def get_store() -> DeviceStore:
    global _STORE
    with _STORE_LOCK:
        if _STORE is None:
            _STORE = DeviceStore()
        return _STORE


def reset_store() -> None:
    """Test/deploy hook: drop the cached store so a new DB path takes effect."""
    global _STORE
    with _STORE_LOCK:
        _STORE = None


def create_pairing_code(user_id: int, **kwargs: Any) -> dict[str, Any]:
    return get_store().create_pairing_code(user_id, **kwargs)


def pair_device(pairing_code: str, **kwargs: Any) -> dict[str, Any]:
    return get_store().pair_device(pairing_code, **kwargs)


def authenticate(token: str) -> dict[str, Any]:
    return get_store().authenticate(token)


def is_live_owner(user_id: Any) -> bool:
    """Live OWNER re-check for one bound user (see ``DeviceStore``)."""
    return get_store().is_live_owner(user_id)


def has_capability(user_id: Any, capability: str, **kwargs: Any) -> bool:
    """Live effective-capability check for one bound user (see ``DeviceStore``)."""
    return get_store().has_capability(user_id, capability, **kwargs)


def revoke(device_id: str) -> bool:
    return get_store().revoke(device_id)


def rotate(device_id: str, **kwargs: Any) -> dict[str, Any]:
    return get_store().rotate(device_id, **kwargs)


def audit(event_type: str, **kwargs: Any) -> None:
    """Best-effort audit row on the shared state.sqlite3 surface. Never raises."""
    try:
        get_store().record_audit(event_type=event_type, **kwargs)
    except Exception:  # noqa: BLE001 - audit must never break the request
        pass
