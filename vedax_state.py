#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VedaX persistent SQLite WAL state store (stdlib-only, multi-process safe).

Replaces ephemeral `/run` JSON files and in-memory-only caches for security- and
reliability-critical state:
  1. `revoked_sessions` & `user_revocations` (P0-1 / P0-2 / P1-9, fail-closed)
  2. `initdata_replays` (P0-2 atomic cross-process SHA-256 anti-replay, fail-closed)
  3. `alert_events` & `alert_deliveries` (P0-4 persistent Outbox with crash recovery)
  4. `alert_subscribers` (P0-2 / P0-4 private-chat-only distinct user_id & chat_id)
  5. `update_inbox` & `bot_leases` (P1-8 persistent Update Inbox & single-consumer lock)

Never stores state in `/run`; default path is `<data>/state.sqlite3`
(configurable via `VEDAX_STATE_DB`). Raises `StateStoreError` on any I/O, lock,
or database corruption error so security checks can fail closed.
"""
from __future__ import annotations

import hmac
import json
import errno
import os
import secrets
import socket
import sqlite3
import threading
import time
import uuid
from typing import Any

import vedax_capabilities
from vedax_sqlite import open_sqlite

DEFAULT_STATE_DB = os.path.join(os.environ.get("VC_DATA", ".local"), "state.sqlite3")

ROLE_OWNER = "OWNER"
ROLE_ADMIN = "ADMIN"
ROLE_VIEWER = "VIEWER"
ROLE_PENDING = "PENDING"
ROLE_DENIED = "DENIED"
ROLE_REVOKED = "REVOKED"
ROLE_BANNED = "BANNED"

SCOPE_DASHBOARD_READ = "dashboard.read"
SCOPE_DASHBOARD_OPS = "dashboard.ops"
SCOPE_OWNER_MANAGE = "owner.manage"

ALLOWED_TEMP_ADMIN_TTLS = (3600, 86400)
DEFAULT_SESSION_ADMIN_TTL = 3600
MAX_SESSION_ADMIN_TTL = 3600
DEFAULT_READONLY_SESSION_TTL = 3600
DEFAULT_APPROVAL_TTL = 300.0
DEFAULT_PERM_CONFIRM_TTL = 180.0
DEFAULT_ACTION_CONFIRM_TTL = 120.0


class StateStoreError(RuntimeError):
    """Raised when persistent state cannot be safely read or written (fail-closed)."""


class RollbackKeyRotationRequiredError(StateStoreError):
    """Raised when target rollback format cannot represent active user-level revocations."""

    def __init__(self, message: str, *, user_ids: list[int] | None = None):
        super().__init__(message)
        self.user_ids = list(user_ids or [])
        self.user_revocation_count = len(self.user_ids)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS revoked_sessions (
    jti TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    cookie_version TEXT NOT NULL,
    expires_at REAL NOT NULL,
    revoked_at REAL NOT NULL,
    reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions(expires_at);

CREATE TABLE IF NOT EXISTS user_revocations (
    user_id INTEGER PRIMARY KEY,
    revoked_before REAL NOT NULL,
    updated_at REAL NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    revocation_gen INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS initdata_replays (
    digest TEXT PRIMARY KEY,
    expires_at REAL NOT NULL,
    consumed_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_initdata_replays_exp ON initdata_replays(expires_at);

CREATE TABLE IF NOT EXISTS alert_subscribers (
    user_id INTEGER PRIMARY KEY,
    chat_id INTEGER NOT NULL,
    chat_type TEXT NOT NULL CHECK(chat_type = 'private'),
    enabled INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_events (
    event_id TEXT PRIMARY KEY,
    event_key TEXT NOT NULL,
    signal_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    node TEXT NOT NULL,
    summary TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    current_state TEXT NOT NULL CHECK(current_state IN ('active', 'recovered')),
    recovery_time REAL,
    last_known_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    data_freshness TEXT NOT NULL DEFAULT 'UNKNOWN',
    alert_enqueued INTEGER NOT NULL DEFAULT 0,
    recovery_enqueued INTEGER NOT NULL DEFAULT 0,
    healthy_streak INTEGER NOT NULL DEFAULT 0,
    last_healthy_obs_id TEXT,
    last_eval_obs_id TEXT,
    last_episode_at REAL NOT NULL,
    recovery_cur_status TEXT,
    recovery_freshness TEXT
);
CREATE INDEX IF NOT EXISTS idx_alert_events_key_state ON alert_events(event_key, current_state);

CREATE TABLE IF NOT EXISTS alert_node_status (
    node TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    delivery_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    event_key TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('alert', 'recovery')),
    recipient_user_id INTEGER NOT NULL,
    recipient_chat_id INTEGER NOT NULL,
    message_text TEXT NOT NULL,
    button_label TEXT NOT NULL DEFAULT '',
    delivery_state TEXT NOT NULL CHECK(delivery_state IN ('PENDING', 'IN_FLIGHT', 'SENT', 'RETRY', 'DEAD_LETTER', 'CANCELLED')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at REAL NOT NULL,
    lease_expires_at REAL,
    claim_token TEXT,
    claim_gen INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    telegram_message_id INTEGER,
    created_at REAL NOT NULL,
    sent_at REAL,
    UNIQUE(event_id, kind, recipient_chat_id)
);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_due ON alert_deliveries(delivery_state, next_attempt_at);

CREATE TABLE IF NOT EXISTS update_inbox (
    update_id INTEGER PRIMARY KEY,
    payload_json TEXT NOT NULL,
    source TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('RECEIVED', 'PROCESSING', 'DONE', 'FAILED', 'DEAD_LETTER')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at REAL NOT NULL,
    lease_expires_at REAL,
    claim_token TEXT,
    claim_gen INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    received_at REAL NOT NULL,
    processed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_update_inbox_due ON update_inbox(state, next_attempt_at);

CREATE TABLE IF NOT EXISTS side_effect_journal (
    effect_key TEXT PRIMARY KEY,
    update_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'COMPLETED',
    phase_data TEXT NOT NULL DEFAULT '{}',
    owner_token TEXT,
    lease_expires_at REAL,
    updated_at REAL,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    name TEXT PRIMARY KEY,
    source_path TEXT NOT NULL DEFAULT '',
    source_sig TEXT NOT NULL DEFAULT '',
    imported_count INTEGER NOT NULL DEFAULT 0,
    migrated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS bot_leases (
    lease_name TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    acquired_at REAL NOT NULL,
    heartbeat_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    lease_gen INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS poller_checkpoints (
    lease_name TEXT PRIMARY KEY,
    next_offset INTEGER NOT NULL DEFAULT 0,
    owner_id TEXT NOT NULL,
    lease_gen INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER PRIMARY KEY,
    role TEXT NOT NULL CHECK(role IN ('OWNER', 'ADMIN', 'VIEWER', 'PENDING', 'DENIED', 'REVOKED', 'BANNED')),
    role_version INTEGER NOT NULL DEFAULT 1,
    banned INTEGER NOT NULL DEFAULT 0,
    username TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL,
    updated_by INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS role_grants (
    grant_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'VIEWER')),
    grant_type TEXT NOT NULL CHECK(grant_type IN ('temporary', 'permanent', 'session_only', 'readonly_persistent', 'readonly_session')),
    scope_json TEXT NOT NULL DEFAULT '[]',
    session_jti TEXT NOT NULL DEFAULT '',
    granted_by INTEGER NOT NULL,
    granted_at REAL NOT NULL,
    expires_at REAL,
    revoked_at REAL,
    revoked_by INTEGER,
    revoke_reason TEXT NOT NULL DEFAULT '',
    expiry_notified_at REAL
);
CREATE INDEX IF NOT EXISTS idx_role_grants_user_active ON role_grants(user_id, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_role_grants_jti ON role_grants(session_jti);

CREATE TABLE IF NOT EXISTS approval_requests (
    request_id TEXT PRIMARY KEY,
    callback_key TEXT NOT NULL UNIQUE,
    callback_nonce TEXT NOT NULL,
    applicant_user_id INTEGER NOT NULL,
    applicant_username TEXT NOT NULL DEFAULT '',
    request_type TEXT NOT NULL DEFAULT 'desktop_qr_login',
    login_challenge_id TEXT NOT NULL UNIQUE,
    requested_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('PENDING', 'AWAITING_PERM_CONFIRM', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED', 'SEND_FAILED')),
    decision TEXT NOT NULL DEFAULT '',
    decided_at REAL,
    decided_by INTEGER,
    grant_id TEXT NOT NULL DEFAULT '',
    tg_chat_id INTEGER,
    tg_message_id INTEGER,
    perm_confirm_nonce TEXT NOT NULL DEFAULT '',
    perm_confirm_expires_at REAL,
    consumed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_approval_requests_status_exp ON approval_requests(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_approval_requests_applicant ON approval_requests(applicant_user_id, requested_at);
CREATE INDEX IF NOT EXISTS idx_approval_requests_challenge ON approval_requests(login_challenge_id);
CREATE INDEX IF NOT EXISTS idx_approval_requests_callback ON approval_requests(callback_key);

CREATE TABLE IF NOT EXISTS action_confirmations (
    confirm_token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    session_jti TEXT NOT NULL,
    action TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used_at REAL
);
CREATE INDEX IF NOT EXISTS idx_action_confirmations_exp ON action_confirmations(expires_at);

CREATE TABLE IF NOT EXISTS role_audit_log (
    audit_id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    actor_user_id INTEGER NOT NULL,
    target_user_id INTEGER NOT NULL DEFAULT 0,
    event_type TEXT NOT NULL,
    grant_id TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_role_audit_log_ts ON role_audit_log(ts DESC);
"""

DEFAULT_INBOX_DONE_RETENTION_SEC = 86400.0
DEFAULT_INBOX_DLQ_RETENTION_SEC = 7 * 86400.0
MAX_INBOX_TEXT_LEN = 4096


def sanitize_update_for_inbox(item: dict[str, Any]) -> dict[str, Any]:
    """Strip non-essential Telegram payload fields before persisting into update_inbox.

    Retains only the minimal routing/auth metadata needed by dispatch_update:
      - message/edited_message.{message_id, date, text[:4096], chat.{id,type}, from.{id,username,first_name,is_bot}}
      - callback_query.{id, data[:128], from.{id,username,first_name,is_bot}, message.{message_id, date, chat.{id,type}}}
    Media binaries, captions, entities, forwards, contacts, locations, and reply chains are dropped.
    """
    uid = int(item["update_id"])
    minimal: dict[str, Any] = {"update_id": uid}

    def _clean_chat(raw_chat: Any) -> dict[str, Any]:
        chat_out: dict[str, Any] = {}
        if isinstance(raw_chat, dict):
            if isinstance(raw_chat.get("id"), int) and not isinstance(raw_chat.get("id"), bool):
                chat_out["id"] = raw_chat["id"]
            if isinstance(raw_chat.get("type"), str):
                chat_out["type"] = raw_chat["type"][:32]
        return chat_out

    def _clean_from(raw_from: Any) -> dict[str, Any]:
        from_out: dict[str, Any] = {}
        if isinstance(raw_from, dict):
            if isinstance(raw_from.get("id"), int) and not isinstance(raw_from.get("id"), bool):
                from_out["id"] = raw_from["id"]
            if isinstance(raw_from.get("username"), str):
                from_out["username"] = raw_from["username"][:64]
            if isinstance(raw_from.get("first_name"), str):
                from_out["first_name"] = raw_from["first_name"][:64]
            if isinstance(raw_from.get("is_bot"), bool):
                from_out["is_bot"] = raw_from["is_bot"]
        return from_out

    for key in ("message", "edited_message"):
        raw_msg = item.get(key)
        if not isinstance(raw_msg, dict):
            continue
        msg_out: dict[str, Any] = {}
        if isinstance(raw_msg.get("message_id"), int) and not isinstance(raw_msg.get("message_id"), bool):
            msg_out["message_id"] = raw_msg["message_id"]
        if isinstance(raw_msg.get("date"), (int, float)) and not isinstance(raw_msg.get("date"), bool):
            msg_out["date"] = int(raw_msg["date"])
        raw_text = raw_msg.get("text")
        if isinstance(raw_text, str):
            msg_out["text"] = raw_text[:MAX_INBOX_TEXT_LEN]
        chat_out = _clean_chat(raw_msg.get("chat"))
        if chat_out:
            msg_out["chat"] = chat_out
        from_out = _clean_from(raw_msg.get("from"))
        if from_out:
            msg_out["from"] = from_out
        if msg_out:
            minimal[key] = msg_out

    raw_cb = item.get("callback_query")
    if isinstance(raw_cb, dict):
        cb_out: dict[str, Any] = {}
        if isinstance(raw_cb.get("id"), str) and raw_cb["id"]:
            cb_out["id"] = raw_cb["id"][:128]
        if isinstance(raw_cb.get("data"), str):
            cb_out["data"] = raw_cb["data"][:128]
        from_out = _clean_from(raw_cb.get("from"))
        if from_out:
            cb_out["from"] = from_out
        raw_cb_msg = raw_cb.get("message")
        if isinstance(raw_cb_msg, dict):
            cb_msg_out: dict[str, Any] = {}
            if isinstance(raw_cb_msg.get("message_id"), int) and not isinstance(raw_cb_msg.get("message_id"), bool):
                cb_msg_out["message_id"] = raw_cb_msg["message_id"]
            if isinstance(raw_cb_msg.get("date"), (int, float)) and not isinstance(raw_cb_msg.get("date"), bool):
                cb_msg_out["date"] = int(raw_cb_msg["date"])
            chat_out = _clean_chat(raw_cb_msg.get("chat"))
            if chat_out:
                cb_msg_out["chat"] = chat_out
            if cb_msg_out:
                cb_out["message"] = cb_msg_out
        if cb_out:
            minimal["callback_query"] = cb_out
    return minimal


def default_state_db_path() -> str:
    env_p = (os.environ.get("VEDAX_STATE_DB") or "").strip()
    return env_p if env_p else DEFAULT_STATE_DB


def _lease_owner_alive(owner_id: str) -> bool:
    """Fail-closed liveness probe for `host:pid:token` lease owners."""
    try:
        parts = str(owner_id or "").split(":")
        host = parts[0]
        pid = int(parts[1])
    except (IndexError, ValueError):
        return True
    try:
        if host != socket.gethostname():
            return True  # cannot verify another host: assume alive
    except OSError:
        return True
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
            if not handle:
                return False
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        except Exception:  # noqa: BLE001
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return getattr(exc, "errno", None) != errno.ESRCH
    return True


class StateStore:
    """Thread-safe & multi-process-safe SQLite WAL persistent store."""

    def __init__(self, db_path: str | None = None, *, busy_timeout_ms: int = 5000):
        self.db_path = db_path or default_state_db_path()
        self.busy_timeout_ms = max(500, int(busy_timeout_ms))
        self._init_lock = threading.Lock()
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        try:
            return open_sqlite(
                self.db_path,
                timeout=self.busy_timeout_ms / 1000.0,
                busy_timeout_ms=self.busy_timeout_ms,
                isolation_level=None,  # explicit BEGIN IMMEDIATE transactions
                wal=True,
                synchronous="FULL",
                foreign_keys=True,
                ensure_dir=True,
                chmod_600=True,
            )
        except (OSError, sqlite3.Error) as exc:
            raise StateStoreError(f"state db open failed: {type(exc).__name__}") from exc

    def _migrate_columns(self, con: sqlite3.Connection) -> None:
        """Idempotently add v1.1.1 / v1.1.2 columns when opening an existing state.sqlite3."""
        migrations = (
            ("alert_events", "last_healthy_obs_id", "TEXT"),
            ("alert_events", "last_eval_obs_id", "TEXT"),
            ("alert_events", "recovery_cur_status", "TEXT"),
            ("alert_events", "recovery_freshness", "TEXT"),
            ("alert_deliveries", "claim_token", "TEXT"),
            ("alert_deliveries", "claim_gen", "INTEGER NOT NULL DEFAULT 0"),
            ("update_inbox", "claim_token", "TEXT"),
            ("update_inbox", "claim_gen", "INTEGER NOT NULL DEFAULT 0"),
            ("side_effect_journal", "status", "TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'"),
            ("side_effect_journal", "phase_data", "TEXT NOT NULL DEFAULT '{}'"),
            ("side_effect_journal", "owner_token", "TEXT"),
            ("side_effect_journal", "lease_expires_at", "REAL"),
            ("side_effect_journal", "updated_at", "REAL"),
            ("side_effect_journal", "last_error", "TEXT"),
            ("bot_leases", "lease_gen", "INTEGER NOT NULL DEFAULT 1"),
            ("user_revocations", "revocation_gen", "INTEGER NOT NULL DEFAULT 1"),
        )
        for tbl, col, col_def in migrations:
            cols = {str(r["name"]) for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()}
            if col in cols:
                continue
            try:
                con.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_def}")
            except sqlite3.OperationalError as exc:
                # A second process (dashboard + bot booting together) may have added the
                # column between our PRAGMA read and this ALTER. That race is benign.
                if "duplicate column name" in str(exc).lower():
                    continue
                raise

    def ensure_initialized(self) -> None:
        if self._initialized and os.path.exists(self.db_path):
            return
        with self._init_lock:
            con = self._connect()
            try:
                con.executescript(_SCHEMA_SQL)
                self._migrate_columns(con)
                vedax_capabilities.ensure_schema(self.db_path)
                con.execute(
                    """
                    INSERT OR IGNORE INTO schema_migrations(name, source_path, source_sig, imported_count, migrated_at)
                    VALUES('v116_rbac_approval_schema', 'vedax_state', 'v1.1.6', 0, ?)
                    """,
                    (float(time.time()),),
                )
                self._initialized = True
            except sqlite3.Error as exc:
                raise StateStoreError(f"state db schema init failed: {type(exc).__name__}") from exc
            finally:
                con.close()
        try:
            vedax_capabilities.migrate_defaults(self.db_path)
        except vedax_capabilities.CapabilityError as exc:
            raise StateStoreError(f"capability migration failed: {exc.code}") from exc

    def checkpoint_wal(self, mode: str = "TRUNCATE") -> tuple[int, int, int]:
        """Flush WAL frames into main DB file before backup/rollback archival."""
        m = str(mode or "TRUNCATE").upper()
        if m not in ("PASSIVE", "FULL", "RESTART", "TRUNCATE"):
            raise ValueError("invalid wal_checkpoint mode")
        self.ensure_initialized()
        con = self._connect()
        try:
            row = con.execute(f"PRAGMA wal_checkpoint({m})").fetchone()
            if row is None:
                return (0, 0, 0)
            return (int(row[0]), int(row[1]), int(row[2]))
        except (OSError, sqlite3.Error) as exc:
            raise StateStoreError(f"wal checkpoint failed: {type(exc).__name__}") from exc
        finally:
            try:
                con.close()
            except sqlite3.Error:
                pass

    def checkpoint_wal_strict(self, mode: str = "TRUNCATE") -> tuple[int, int, int]:
        """Strict WAL checkpoint: fails closed if busy != 0 or frames remain uncheckpointed."""
        busy, log_frames, ckpt_frames = self.checkpoint_wal(mode)
        if busy != 0 or (log_frames > 0 and ckpt_frames < log_frames):
            raise StateStoreError(
                f"wal checkpoint incomplete (busy={busy}, log={log_frames}, checkpointed={ckpt_frames}); "
                "stop active readers/writers or archive state.sqlite3 + state.sqlite3-wal + state.sqlite3-shm together"
            )
        return (busy, log_frames, ckpt_frames)

    def _with_conn(self, write: bool, fn):
        self.ensure_initialized()
        con = self._connect()
        try:
            if write:
                con.execute("BEGIN IMMEDIATE")
            try:
                res = fn(con)
                if write:
                    con.execute("COMMIT")
                return res
            except Exception:
                if write:
                    try:
                        con.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
        except StateStoreError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise StateStoreError(f"state db error: {type(exc).__name__}") from exc
        finally:
            try:
                con.close()
            except sqlite3.Error:
                pass

    # -------------------------------------------------------- P0-1 / P0-2 / P1-9 Sessions
    def revoke_jti(
        self,
        jti: str,
        user_id: int,
        cookie_version: str,
        expires_at: float,
        *,
        reason: str = "logout",
        now: float | None = None,
    ) -> None:
        ts = float(time.time() if now is None else now)
        if not jti or float(expires_at) <= ts:
            return

        def _op(con: sqlite3.Connection) -> None:
            con.execute("DELETE FROM revoked_sessions WHERE expires_at <= ?", (ts,))
            con.execute(
                """
                INSERT INTO revoked_sessions(jti, user_id, cookie_version, expires_at, revoked_at, reason)
                VALUES(?, ?, ?, ?, ?, ?)
                ON CONFLICT(jti) DO UPDATE SET
                    expires_at = MAX(expires_at, excluded.expires_at),
                    revoked_at = excluded.revoked_at,
                    reason = excluded.reason
                """,
                (str(jti), int(user_id), str(cookie_version), float(expires_at), ts, str(reason)[:120]),
            )

        self._with_conn(True, _op)

    def _revoke_user_sessions_in_tx(
        self,
        con: sqlite3.Connection,
        user_id: int,
        cutoff: float,
        ts: float,
        reason: str,
    ) -> int:
        con.execute(
            """
            INSERT INTO user_revocations(user_id, revoked_before, updated_at, reason, revocation_gen)
            VALUES(?, ?, ?, ?, 1)
            ON CONFLICT(user_id) DO UPDATE SET
                revoked_before = MAX(revoked_before, excluded.revoked_before),
                updated_at = excluded.updated_at,
                reason = excluded.reason,
                revocation_gen = revocation_gen + 1
            """,
            (int(user_id), float(cutoff), float(ts), str(reason)[:120]),
        )
        row = con.execute(
            "SELECT revocation_gen FROM user_revocations WHERE user_id = ?",
            (int(user_id),),
        ).fetchone()
        return int(row["revocation_gen"]) if row else 1

    def revoke_user_sessions(
        self,
        user_id: int,
        *,
        revoked_before: float | None = None,
        reason: str = "user_removed",
        now: float | None = None,
    ) -> int:
        """Atomically bump user's monotonic `revocation_gen` and advance `revoked_before`.

        Using a monotonic generation counter makes user-level revocation immune to both
        same-second re-login races and NTP clock backward steps.
        """
        ts = float(time.time() if now is None else now)
        cutoff = float(ts if revoked_before is None else revoked_before)

        def _op(con: sqlite3.Connection) -> int:
            return self._revoke_user_sessions_in_tx(con, int(user_id), cutoff, ts, reason)

        return int(self._with_conn(True, _op))

    def get_user_revocation_gen(self, user_id: int) -> int:
        """Return current monotonic user revocation generation (0 if never revoked)."""
        def _op(con: sqlite3.Connection) -> int:
            row = con.execute(
                "SELECT revocation_gen FROM user_revocations WHERE user_id = ?",
                (int(user_id),),
            ).fetchone()
            return int(row["revocation_gen"]) if row is not None else 0

        return int(self._with_conn(False, _op))

    def is_session_revoked(
        self,
        *,
        jti: str | None,
        user_id: int,
        issued_at: float | None = None,
        revocation_gen: int | None = None,
        now: float | None = None,
    ) -> bool:
        """Return True if jti is revoked OR user has been revoked since this session was issued.

        When `revocation_gen` is present (v1.1.4+), compares against monotonic `user_revocations.revocation_gen`,
        eliminating same-second re-login races and NTP backward-step bypasses.
        For legacy cookies without `revocation_gen`, falls back to `issued_at is None or issued_at <= revoked_before`.
        Raises StateStoreError if DB cannot be verified (callers MUST fail closed).
        """
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> bool:
            if jti:
                row = con.execute(
                    "SELECT expires_at FROM revoked_sessions WHERE jti = ?",
                    (str(jti),),
                ).fetchone()
                if row is not None and float(row["expires_at"]) > ts:
                    return True
            urow = con.execute(
                "SELECT revoked_before, revocation_gen FROM user_revocations WHERE user_id = ?",
                (int(user_id),),
            ).fetchone()
            if urow is not None:
                cur_gen = int(urow["revocation_gen"] or 1)
                if revocation_gen is not None:
                    if int(revocation_gen) < cur_gen:
                        return True
                    return False
                cutoff = float(urow["revoked_before"])
                # Sessions without iat (pre-v1.0 legacy) are revoked if cutoff is set;
                # pre-v1.1.4 sessions with iat are revoked if issued_at <= cutoff.
                if issued_at is None or float(issued_at) <= cutoff:
                    return True
            return False

        return bool(self._with_conn(False, _op))

    def count_revoked_sessions(self, *, now: float | None = None) -> int:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> int:
            row = con.execute(
                "SELECT COUNT(*) AS cnt FROM revoked_sessions WHERE expires_at > ?",
                (ts,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

        return int(self._with_conn(False, _op))

    def prune_expired_revocations(self, *, now: float | None = None) -> int:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> int:
            cur = con.execute("DELETE FROM revoked_sessions WHERE expires_at <= ?", (ts,))
            return int(cur.rowcount or 0)

        return int(self._with_conn(True, _op))

    def migrate_legacy_revoked_jti(
        self,
        legacy_path: str,
        *,
        now: float | None = None,
        before_commit_hook: Any = None,
    ) -> dict[str, Any]:
        """Idempotently import unexpired v1.0 `the legacy volatile directory/revoked_jti.json` entries into SQLite.

        - Missing file => no-op (`status="not_found"`).
        - Unreadable or corrupt JSON => raises `StateStoreError` so callers fail closed.
        - SQLite failure or crash mid-transaction => atomic rollback; re-running completes cleanly.
        - Same `(ino, mtime_ns, size)` already migrated => fast idempotent no-op (`status="already_migrated"`).
        """
        ts = float(time.time() if now is None else now)
        if not legacy_path or not os.path.exists(legacy_path):
            return {"status": "not_found", "imported": 0, "skipped_expired": 0}
        try:
            st = os.stat(legacy_path)
            sig = f"{st.st_ino}:{st.st_mtime_ns}:{st.st_size}"
            with open(legacy_path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError) as exc:
            raise StateStoreError(f"legacy revoked_jti read/parse failed: {type(exc).__name__}") from exc
        if not isinstance(raw, dict):
            raise StateStoreError("legacy revoked_jti format invalid: expected JSON object")

        valid_entries: list[tuple[str, float]] = []
        skipped_expired = 0
        for k, v in raw.items():
            jti = str(k or "").strip()
            if not jti or isinstance(v, bool) or not isinstance(v, (int, float)):
                raise StateStoreError("legacy revoked_jti contains malformed entry")
            exp = float(v)
            if exp > ts:
                valid_entries.append((jti, exp))
            else:
                skipped_expired += 1

        mig_name = f"v10_revoked_jti:{os.path.abspath(legacy_path)}"

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            prev = con.execute(
                "SELECT source_sig, imported_count FROM schema_migrations WHERE name = ?",
                (mig_name,),
            ).fetchone()
            if prev is not None and str(prev["source_sig"]) == sig:
                return {
                    "status": "already_migrated",
                    "imported": 0,
                    "previous_imported": int(prev["imported_count"]),
                    "skipped_expired": skipped_expired,
                }
            imported = 0
            for jti, exp in valid_entries:
                con.execute(
                    """
                    INSERT INTO revoked_sessions(jti, user_id, cookie_version, expires_at, revoked_at, reason)
                    VALUES(?, 0, 'legacy-v10', ?, ?, 'migrated_v10_revoked_jti')
                    ON CONFLICT(jti) DO UPDATE SET
                        expires_at = MAX(expires_at, excluded.expires_at)
                    """,
                    (jti, exp, ts),
                )
                imported += 1
            if before_commit_hook is not None:
                before_commit_hook()
            con.execute(
                """
                INSERT INTO schema_migrations(name, source_path, source_sig, imported_count, migrated_at)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    source_sig = excluded.source_sig,
                    imported_count = excluded.imported_count,
                    migrated_at = excluded.migrated_at
                """,
                (mig_name, os.path.abspath(legacy_path), sig, imported, ts),
            )
            return {
                "status": "migrated",
                "imported": imported,
                "skipped_expired": skipped_expired,
            }

        return self._with_conn(True, _op)

    def list_user_revocations(self) -> list[dict[str, Any]]:
        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = con.execute(
                "SELECT user_id, revoked_before, updated_at, reason FROM user_revocations ORDER BY user_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

        return self._with_conn(False, _op)

    _V112_PREPARED_SIDE_EFFECT_MARKERS = (
        "normalized_from_legacy_unverified_for_v112_rollback",
        "normalized_for_v112_rollback",
    )

    def inspect_rollback_requirements(

        self,
        target_version: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Analyze active revocations & queue backlog to enforce durable rollback session invalidation.

        Key finding verified against real backups:
          - `v1.0` stores `revoked_jti.json` in `the legacy volatile directory` (tmpfs, lost on host reboot),
            cannot represent `user_revocations`, AND its `purge_tokens()` deletes `revoked_jti.json`
            after 180s on any `/login` visit!
          - `pre-v1.0` lacks both `revoked_jti.json` and `user_revocations` checks.
        Therefore, whenever ANY unexpired desktop QR/legacy revocation OR ANY user-level revocation
        exists, rolling back to EITHER `v1.0` or `pre-v1.0` MUST rotate `the session signing key`
        (requiring all desktop users to re-scan QR). Unrevoked desktop QR sessions can ONLY be preserved
        when ZERO unexpired QR revocations and ZERO user-level revocations exist.
        """
        tgt = str(target_version or "").strip().lower()
        if tgt not in ("v1.1.5", "v1.1.2", "v1.0", "pre-v1.0"):
            raise ValueError(f"unsupported rollback target: {target_version}")
        ts = float(time.time() if now is None else now)

        if tgt == "v1.1.5":
            def _op_v115(con: sqlite3.Connection) -> tuple[list[int], int, int, int, int]:
                role_rows = con.execute(
                    """
                    SELECT DISTINCT user_id FROM user_roles
                    WHERE role IN ('ADMIN', 'VIEWER', 'BANNED', 'REVOKED', 'DENIED')
                    UNION
                    SELECT DISTINCT user_id FROM role_grants
                    WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
                    ORDER BY user_id ASC
                    """,
                    (ts,),
                ).fetchall()
                grant_cnt_row = con.execute(
                    "SELECT COUNT(*) AS cnt FROM role_grants WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
                    (ts,),
                ).fetchone()
                pend_row = con.execute(
                    "SELECT COUNT(*) AS cnt FROM approval_requests WHERE status IN ('PENDING', 'AWAITING_PERM_CONFIRM')"
                ).fetchone()
                ib_row = con.execute(
                    "SELECT COUNT(*) AS cnt FROM update_inbox WHERE state IN ('RECEIVED', 'FAILED', 'PROCESSING')"
                ).fetchone()
                ob_row = con.execute(
                    "SELECT COUNT(*) AS cnt FROM alert_deliveries WHERE delivery_state IN ('PENDING', 'RETRY', 'IN_FLIGHT')"
                ).fetchone()
                return (
                    [int(r["user_id"]) for r in role_rows],
                    int(grant_cnt_row["cnt"]) if grant_cnt_row else 0,
                    int(pend_row["cnt"]) if pend_row else 0,
                    int(ib_row["cnt"]) if ib_row else 0,
                    int(ob_row["cnt"]) if ob_row else 0,
                )

            affected_uids, active_grants, pend_reqs, pending_inbox, pending_outbox = self._with_conn(False, _op_v115)
            return {
                "target_version": "v1.1.5",
                "v115_rollback_safe": True,
                "affected_v116_user_ids": affected_uids,
                "active_v116_grants": active_grants,
                "pending_approval_requests": pend_reqs,
                "miniapp_key_rotation_recommended": active_grants > 0,
                "desktop_key_rotation_required": False,
                "miniapp_key_removal_required": False,
                "preserves_owner_v115_qr_sessions": True,
                "pending_inbox_count": pending_inbox,
                "pending_outbox_count": pending_outbox,
                "reason": (
                    "v1.1.5 ignores v1.1.6 user_roles/role_grants/approval_requests tables; before restoring v1.1.5 code, "
                    "archive v1.1.6 tables, revoke non-OWNER v1.1.6 sessions in user_revocations, and rotate Mini App key if active grants exist"
                ),
            }

        if tgt == "v1.1.2":
            def _op_v112(con: sqlite3.Connection) -> tuple[list[str], list[str], list[str], list[str], int, int]:
                leg_rows = con.execute(
                    "SELECT effect_key FROM side_effect_journal WHERE status = 'LEGACY_UNVERIFIED' ORDER BY effect_key ASC"
                ).fetchall()
                inp_rows = con.execute(
                    """
                    SELECT effect_key, status, owner_token, lease_expires_at, last_error
                    FROM side_effect_journal
                    WHERE status IN ('CLAIMED', 'DESKTOP_ROTATED', 'ROTATED_PENDING_REPLY')
                    ORDER BY effect_key ASC
                    """
                ).fetchall()
                all_inp: list[str] = []
                prepared_inp: list[str] = []
                unprepared_inp: list[str] = []
                for r in inp_rows:
                    ek = str(r["effect_key"])
                    all_inp.append(ek)
                    if (
                        str(r["status"] or "") == "CLAIMED"
                        and r["owner_token"] is None
                        and r["lease_expires_at"] is None
                        and str(r["last_error"] or "") in self._V112_PREPARED_SIDE_EFFECT_MARKERS
                    ):
                        prepared_inp.append(ek)
                    else:
                        unprepared_inp.append(ek)
                ib_row = con.execute(
                    "SELECT COUNT(*) AS cnt FROM update_inbox WHERE state IN ('RECEIVED', 'FAILED', 'PROCESSING')"
                ).fetchone()
                ob_row = con.execute(
                    "SELECT COUNT(*) AS cnt FROM alert_deliveries WHERE delivery_state IN ('PENDING', 'RETRY', 'IN_FLIGHT')"
                ).fetchone()
                return (
                    [str(r["effect_key"]) for r in leg_rows],
                    all_inp,
                    unprepared_inp,
                    prepared_inp,
                    int(ib_row["cnt"]) if ib_row else 0,
                    int(ob_row["cnt"]) if ob_row else 0,
                )

            leg_keys, inp_keys, unprepared_inp_keys, prepared_keys, pending_inbox, pending_outbox = self._with_conn(False, _op_v112)
            needs_norm = (len(leg_keys) > 0) or (len(unprepared_inp_keys) > 0)
            return {
                "target_version": "v1.1.2",
                "legacy_unverified_side_effects": leg_keys,
                "in_progress_side_effects": inp_keys,
                "unprepared_in_progress_side_effects": unprepared_inp_keys,
                "prepared_v112_retry_side_effects": prepared_keys,
                "requires_side_effect_normalization": needs_norm,
                "v112_rollback_safe": not needs_norm,
                "desktop_key_rotation_required": False,
                "miniapp_key_removal_required": False,
                "preserves_unrevoked_desktop_sessions": True,
                "requires_desktop_rescan": False,
                "pending_inbox_count": pending_inbox,
                "pending_outbox_count": pending_outbox,
                "reason": (
                    "must archive state.sqlite3 and normalize LEGACY_UNVERIFIED / in-progress side_effect_journal rows before rolling back to v1.1.2"
                    if needs_norm
                    else "no unverified or active intermediate side_effect_journal rows; SQLite state is compatible with v1.1.2"
                ),
            }

        def _op(con: sqlite3.Connection) -> tuple[int, list[int], int, int]:
            row = con.execute(
                """
                SELECT COUNT(*) AS cnt FROM revoked_sessions
                WHERE expires_at > ? AND cookie_version IN ('qr-v1', 'legacy-v10')
                """,
                (ts,),
            ).fetchone()
            qr_cnt = int(row["cnt"]) if row else 0
            urows = con.execute(
                "SELECT user_id FROM user_revocations WHERE revoked_before > 0 ORDER BY user_id ASC"
            ).fetchall()
            uids = [int(r["user_id"]) for r in urows]
            ib_row = con.execute(
                "SELECT COUNT(*) AS cnt FROM update_inbox WHERE state IN ('RECEIVED', 'FAILED', 'PROCESSING')"
            ).fetchone()
            ob_row = con.execute(
                "SELECT COUNT(*) AS cnt FROM alert_deliveries WHERE delivery_state IN ('PENDING', 'RETRY', 'IN_FLIGHT')"
            ).fetchone()
            return qr_cnt, uids, int(ib_row["cnt"]) if ib_row else 0, int(ob_row["cnt"]) if ob_row else 0

        qr_rev_count, user_rev_ids, pending_inbox, pending_outbox = self._with_conn(False, _op)
        rotate_desktop = (qr_rev_count > 0) or (len(user_rev_ids) > 0)
        if tgt == "v1.0":
            reason = (
                "v1.0 the legacy volatile directory/revoked_jti.json is deleted by v1.0 purge_tokens() (>180s on /login), "
                "lost on tmpfs reboot, and cannot represent user_revocations; desktop key rotation is mandatory"
                if rotate_desktop
                else "no active QR or user revocations exist; unrevoked desktop sessions may be preserved"
            )
        else:
            reason = (
                "pre-v1.0 has no jti or user-level revocation validator; desktop key rotation is mandatory"
                if rotate_desktop
                else "no active QR or user revocations exist; unrevoked desktop sessions may be preserved"
            )
        return {
            "target_version": tgt,
            "active_qr_session_revocations": qr_rev_count,
            "user_level_revocation_user_ids": user_rev_ids,
            "v10_revocation_durable": False,
            "desktop_key_rotation_required": rotate_desktop,
            "miniapp_key_removal_required": True,
            "preserves_unrevoked_desktop_sessions": not rotate_desktop,
            "requires_desktop_rescan": rotate_desktop,
            "pending_inbox_count": pending_inbox,
            "pending_outbox_count": pending_outbox,
            "reason": reason,
        }

    def export_qr_revocations_to_v10_json(
        self,
        target_path: str,
        *,
        now: float | None = None,
        allow_lossy_with_key_rotation: bool = False,
        before_replace_hook: Any = None,
    ) -> int:
        """Atomically export unexpired desktop QR & legacy revocations to v1.0 `revoked_jti.json` format.

        Raises `RollbackKeyRotationRequiredError` whenever ANY unexpired QR revocation OR user-level
        revocation exists unless `allow_lossy_with_key_rotation=True` is explicitly passed alongside
        `the session signing key` rotation, because v1.0 cannot durably retain revocations across
        `purge_tokens()` (>180s on `/login`), host tmpfs reboot, or `user_revocations`.
        """
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> tuple[dict[str, float], list[int]]:
            urows = con.execute(
                "SELECT user_id FROM user_revocations WHERE revoked_before > 0 ORDER BY user_id ASC"
            ).fetchall()
            user_rev_ids = [int(r["user_id"]) for r in urows]
            rows = con.execute(
                """
                SELECT jti, expires_at FROM revoked_sessions
                WHERE expires_at > ? AND cookie_version IN ('qr-v1', 'legacy-v10')
                """,
                (ts,),
            ).fetchall()
            return ({str(r["jti"]): float(r["expires_at"]) for r in rows}, user_rev_ids)

        data, user_rev_ids = self._with_conn(False, _op)
        if (user_rev_ids or data) and not allow_lossy_with_key_rotation:
            raise RollbackKeyRotationRequiredError(
                f"v1.0 revoked_jti.json cannot durably enforce {len(data)} QR revocation(s) and "
                f"{len(user_rev_ids)} user-level revocation(s) across v1.0 purge_tokens() (>180s /login) "
                "and /run tmpfs reboot; must rotate the session signing key when rolling back to v1.0",
                user_ids=user_rev_ids,
            )

        parent = os.path.dirname(os.path.abspath(target_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = f"{target_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, payload)
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)
        try:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            if before_replace_hook is not None:
                before_replace_hook()
            os.replace(tmp, target_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return len(data)

    # -------------------------------------------------------- P0-2 initData Anti-Replay
    def consume_initdata_digest(
        self,
        digest: str,
        ttl_seconds: float,
        *,
        now: float | None = None,
    ) -> bool:
        """Atomically consume a SHA-256 digest of initData across processes.

        Returns True on first consumption, False on replay.
        Raises StateStoreError if DB is unavailable (fail-closed!).
        """
        ts = float(time.time() if now is None else now)
        exp = ts + max(30.0, float(ttl_seconds))

        def _op(con: sqlite3.Connection) -> bool:
            con.execute("DELETE FROM initdata_replays WHERE expires_at <= ?", (ts,))
            cur = con.execute(
                "INSERT OR IGNORE INTO initdata_replays(digest, expires_at, consumed_at) VALUES(?, ?, ?)",
                (str(digest), exp, ts),
            )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    # -------------------------------------------------------- P0-2 / P0-4 Alert Subscribers
    def upsert_subscriber(
        self,
        user_id: int,
        chat_id: int,
        chat_type: str,
        *,
        enabled: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        if chat_type != "private":
            raise ValueError("仅支持在私聊中登记或订阅告警")
        uid = int(user_id)
        cid = int(chat_id)
        if uid <= 0 or cid <= 0:
            raise ValueError("非法的 Telegram 用户或私聊会话 ID")
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            row = con.execute(
                "SELECT enabled FROM alert_subscribers WHERE user_id = ?",
                (uid,),
            ).fetchone()
            next_enabled = int(bool(row["enabled"]) if (enabled is None and row is not None) else bool(enabled or False))
            con.execute(
                """
                INSERT INTO alert_subscribers(user_id, chat_id, chat_type, enabled, updated_at)
                VALUES(?, ?, 'private', ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    chat_id = excluded.chat_id,
                    chat_type = 'private',
                    enabled = excluded.enabled,
                    updated_at = excluded.updated_at
                """,
                (uid, cid, next_enabled, ts),
            )
            return {
                "user_id": uid,
                "chat_id": cid,
                "chat_type": "private",
                "enabled": bool(next_enabled),
                "updated_at": ts,
            }

        return self._with_conn(True, _op)

    def get_subscriber(self, user_id: int) -> dict[str, Any] | None:
        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            row = con.execute(
                "SELECT user_id, chat_id, chat_type, enabled, updated_at FROM alert_subscribers WHERE user_id = ?",
                (int(user_id),),
            ).fetchone()
            if not row:
                return None
            return {
                "user_id": int(row["user_id"]),
                "chat_id": int(row["chat_id"]),
                "chat_type": str(row["chat_type"]),
                "enabled": bool(row["enabled"]),
                "updated_at": float(row["updated_at"]),
            }

        return self._with_conn(False, _op)

    def active_subscribers(self, allowed_user_ids: set[int]) -> list[dict[str, Any]]:
        if not allowed_user_ids:
            return []

        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = con.execute(
                "SELECT user_id, chat_id, chat_type, enabled, updated_at "
                "FROM alert_subscribers WHERE enabled = 1 AND chat_type = 'private'"
            ).fetchall()
            out = []
            for row in rows:
                uid = int(row["user_id"])
                cid = int(row["chat_id"])
                if uid in allowed_user_ids and cid > 0:
                    out.append({
                        "user_id": uid,
                        "chat_id": cid,
                        "chat_type": "private",
                        "enabled": True,
                        "updated_at": float(row["updated_at"]),
                    })
            return out

        return self._with_conn(False, _op)

    # -------------------------------------------------------- P0-4 Alert Events & Outbox
    def get_active_alert_events(self) -> list[dict[str, Any]]:
        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = con.execute(
                "SELECT * FROM alert_events WHERE current_state = 'active' ORDER BY first_seen DESC"
            ).fetchall()
            return [dict(r) for r in rows]

        return self._with_conn(False, _op)

    def get_recent_recovered_events(self, limit: int = 5) -> list[dict[str, Any]]:
        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = con.execute(
                "SELECT * FROM alert_events WHERE current_state = 'recovered' AND recovery_time IS NOT NULL "
                "ORDER BY recovery_time DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]

        return self._with_conn(False, _op)

    def list_deliveries(self, *, event_id: str | None = None, state: str | None = None) -> list[dict[str, Any]]:
        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            clauses = []
            params: list[Any] = []
            if event_id is not None:
                clauses.append("event_id = ?")
                params.append(event_id)
            if state is not None:
                clauses.append("delivery_state = ?")
                params.append(state)
            where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = con.execute(
                f"SELECT * FROM alert_deliveries{where} ORDER BY created_at ASC",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

        return self._with_conn(False, _op)

    def get_alert_event(self, event_id: str) -> dict[str, Any] | None:
        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            row = con.execute("SELECT * FROM alert_events WHERE event_id = ?", (str(event_id),)).fetchone()
            return dict(row) if row else None

        return self._with_conn(False, _op)

    def claim_due_deliveries(
        self,
        *,
        limit: int = 20,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Atomically reclaim expired IN_FLIGHT leases and claim due PENDING/RETRY deliveries with fencing token."""
        ts = float(time.time() if now is None else now)
        lease_until = ts + max(0.2, float(lease_seconds))

        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            # Crash recovery: reclaim stale IN_FLIGHT rows back to RETRY (or DEAD_LETTER if exhausted)
            con.execute(
                """
                UPDATE alert_deliveries
                SET delivery_state = CASE WHEN attempts >= max_attempts THEN 'DEAD_LETTER' ELSE 'RETRY' END,
                    next_attempt_at = ?,
                    lease_expires_at = NULL,
                    claim_token = NULL,
                    last_error = COALESCE(last_error, 'worker_lease_expired')
                WHERE delivery_state = 'IN_FLIGHT'
                  AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
                """,
                (ts, ts),
            )
            rows = con.execute(
                """
                SELECT * FROM alert_deliveries
                WHERE delivery_state IN ('PENDING', 'RETRY')
                  AND next_attempt_at <= ?
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT ?
                """,
                (ts, int(limit)),
            ).fetchall()
            claimed: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                next_attempts = int(d["attempts"]) + 1
                next_gen = int(d.get("claim_gen") or 0) + 1
                tok = new_id("dclm-")
                con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'IN_FLIGHT',
                        attempts = ?,
                        lease_expires_at = ?,
                        claim_token = ?,
                        claim_gen = ?
                    WHERE delivery_id = ?
                    """,
                    (next_attempts, lease_until, tok, next_gen, d["delivery_id"]),
                )
                d["delivery_state"] = "IN_FLIGHT"
                d["attempts"] = next_attempts
                d["lease_expires_at"] = lease_until
                d["claim_token"] = tok
                d["claim_gen"] = next_gen
                claimed.append(d)
            return claimed

        return self._with_conn(True, _op)

    def verify_and_renew_delivery_claim(
        self,
        delivery_id: str,
        claim_token: str,
        claim_gen: int,
        *,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> bool:
        """Atomically verify delivery claim (token + generation + unexpired lease) and extend lease."""
        ts = float(time.time() if now is None else now)
        lease_until = ts + max(0.2, float(lease_seconds))

        def _op(con: sqlite3.Connection) -> bool:
            cur = con.execute(
                """
                UPDATE alert_deliveries
                SET lease_expires_at = ?
                WHERE delivery_id = ?
                  AND delivery_state = 'IN_FLIGHT'
                  AND claim_token = ?
                  AND claim_gen = ?
                  AND lease_expires_at IS NOT NULL
                  AND lease_expires_at > ?
                """,
                (lease_until, str(delivery_id), str(claim_token), int(claim_gen), ts),
            )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def renew_delivery_lease(
        self,
        delivery_id: str,
        claim_token: str,
        *,
        claim_gen: int | None = None,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> bool:
        """Renew IN_FLIGHT lease ONLY if caller still owns an unexpired fencing token (+ generation)."""
        ts = float(time.time() if now is None else now)
        lease_until = ts + max(0.2, float(lease_seconds))

        def _op(con: sqlite3.Connection) -> bool:
            if claim_gen is not None:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET lease_expires_at = ?
                    WHERE delivery_id = ?
                      AND delivery_state = 'IN_FLIGHT'
                      AND claim_token = ?
                      AND claim_gen = ?
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    """,
                    (lease_until, str(delivery_id), str(claim_token), int(claim_gen), ts),
                )
            else:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET lease_expires_at = ?
                    WHERE delivery_id = ?
                      AND delivery_state = 'IN_FLIGHT'
                      AND claim_token = ?
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    """,
                    (lease_until, str(delivery_id), str(claim_token), ts),
                )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def mark_delivery_sent(
        self,
        delivery_id: str,
        telegram_message_id: int,
        *,
        claim_token: str | None = None,
        claim_gen: int | None = None,
        now: float | None = None,
    ) -> bool:
        ts = float(time.time() if now is None else now)
        if not isinstance(telegram_message_id, int) or telegram_message_id <= 0:
            raise ValueError("SENT requires a valid positive telegram_message_id")

        def _op(con: sqlite3.Connection) -> bool:
            if claim_token is not None and claim_gen is not None:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'SENT',
                        telegram_message_id = ?,
                        sent_at = ?,
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = NULL
                    WHERE delivery_id = ? AND delivery_state = 'IN_FLIGHT' AND claim_token = ? AND claim_gen = ?
                    """,
                    (int(telegram_message_id), ts, str(delivery_id), str(claim_token), int(claim_gen)),
                )
            elif claim_token is not None:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'SENT',
                        telegram_message_id = ?,
                        sent_at = ?,
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = NULL
                    WHERE delivery_id = ? AND delivery_state = 'IN_FLIGHT' AND claim_token = ?
                    """,
                    (int(telegram_message_id), ts, str(delivery_id), str(claim_token)),
                )
            else:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'SENT',
                        telegram_message_id = ?,
                        sent_at = ?,
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = NULL
                    WHERE delivery_id = ?
                    """,
                    (int(telegram_message_id), ts, str(delivery_id)),
                )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def mark_delivery_sent_and_maybe_enqueue_recovery(
        self,
        delivery_id: str,
        telegram_message_id: int,
        *,
        claim_token: str,
        claim_gen: int,
        allowed_user_ids: set[int],
        format_recovery_fn: Any = None,
        delivery_max_attempts: int = 5,
        now: float | None = None,
    ) -> dict[str, bool]:
        """Atomically mark delivery SENT and (if late-confirmed alert on an already-recovered event)
        enqueue the recipient's recovery delivery in the EXACT SAME SQLite transaction.

        Eliminates the crash window between alert SENT commit and late recovery enqueue!
        """
        ts = float(time.time() if now is None else now)
        if not isinstance(telegram_message_id, int) or telegram_message_id <= 0:
            raise ValueError("SENT requires a valid positive telegram_message_id")

        def _op(con: sqlite3.Connection) -> dict[str, bool]:
            row = con.execute(
                """
                SELECT event_id, event_key, kind, recipient_user_id, recipient_chat_id,
                       delivery_state, claim_token, claim_gen
                FROM alert_deliveries
                WHERE delivery_id = ?
                """,
                (str(delivery_id),),
            ).fetchone()
            if (
                row is None
                or str(row["delivery_state"]) != "IN_FLIGHT"
                or str(row["claim_token"] or "") != str(claim_token)
                or int(row["claim_gen"] or 0) != int(claim_gen)
            ):
                return {"recorded": False, "recovery_enqueued": False, "recovery_cancelled": False}

            cur = con.execute(
                """
                UPDATE alert_deliveries
                SET delivery_state = 'SENT',
                    telegram_message_id = ?,
                    sent_at = ?,
                    lease_expires_at = NULL,
                    claim_token = NULL,
                    last_error = NULL
                WHERE delivery_id = ? AND delivery_state = 'IN_FLIGHT' AND claim_token = ? AND claim_gen = ?
                """,
                (int(telegram_message_id), ts, str(delivery_id), str(claim_token), int(claim_gen)),
            )
            if cur.rowcount != 1:
                return {"recorded": False, "recovery_enqueued": False, "recovery_cancelled": False}

            res = {"recorded": True, "recovery_enqueued": False, "recovery_cancelled": False}
            if str(row["kind"]) != "alert":
                return res

            ev_id = str(row["event_id"])
            ekey = str(row["event_key"])
            uid = int(row["recipient_user_id"])
            cid = int(row["recipient_chat_id"])
            ev = con.execute("SELECT * FROM alert_events WHERE event_id = ?", (ev_id,)).fetchone()
            if ev is None or str(ev["current_state"]) != "recovered":
                return res

            sub = con.execute(
                "SELECT chat_id, chat_type, enabled FROM alert_subscribers WHERE user_id = ?",
                (uid,),
            ).fetchone()
            eligible = (
                uid in allowed_user_ids
                and sub is not None
                and bool(sub["enabled"])
                and str(sub["chat_type"]) == "private"
                and int(sub["chat_id"]) == cid
            )
            if eligible:
                rec_msg = format_recovery_fn(dict(ev)) if format_recovery_fn is not None else "VedaX Recovery"
                did_rec = new_id("dlv-")
                c_rec = con.execute(
                    """
                    INSERT OR IGNORE INTO alert_deliveries(
                        delivery_id, event_id, event_key, kind,
                        recipient_user_id, recipient_chat_id, message_text, button_label,
                        delivery_state, attempts, max_attempts, next_attempt_at,
                        lease_expires_at, claim_token, claim_gen,
                        last_error, telegram_message_id, created_at, sent_at
                    ) VALUES (?, ?, ?, 'recovery', ?, ?, ?, '查看完整看板', 'PENDING', 0, ?, ?, NULL, NULL, 0, NULL, NULL, ?, NULL)
                    """,
                    (did_rec, ev_id, ekey, uid, cid, str(rec_msg), int(delivery_max_attempts), ts, ts),
                )
                if c_rec.rowcount == 1:
                    con.execute("UPDATE alert_events SET recovery_enqueued = 1 WHERE event_id = ?", (ev_id,))
                    res["recovery_enqueued"] = True
            else:
                reason = "user_deauthorized_at_late_confirm" if uid not in allowed_user_ids else "recipient_unsubscribed_at_late_confirm"
                did_rec = new_id("dlv-")
                c_can = con.execute(
                    """
                    INSERT OR IGNORE INTO alert_deliveries(
                        delivery_id, event_id, event_key, kind,
                        recipient_user_id, recipient_chat_id, message_text, button_label,
                        delivery_state, attempts, max_attempts, next_attempt_at,
                        lease_expires_at, claim_token, claim_gen,
                        last_error, telegram_message_id, created_at, sent_at
                    ) VALUES (?, ?, ?, 'recovery', ?, ?, '', '查看完整看板', 'CANCELLED', 0, ?, ?, NULL, NULL, 0, ?, NULL, ?, NULL)
                    """,
                    (did_rec, ev_id, ekey, uid, cid, int(delivery_max_attempts), ts, reason, ts),
                )
                if c_can.rowcount == 1:
                    res["recovery_cancelled"] = True
            return res

        return self._with_conn(True, _op)

    def mark_delivery_retry_or_dead(
        self,
        delivery_id: str,
        error: str,
        *,
        claim_token: str | None = None,
        claim_gen: int | None = None,
        retry_delay: float | None = None,
        permanent: bool = False,
        now: float | None = None,
    ) -> str:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> str:
            row = con.execute(
                "SELECT attempts, max_attempts, delivery_state, claim_token, claim_gen FROM alert_deliveries WHERE delivery_id = ?",
                (str(delivery_id),),
            ).fetchone()
            if not row:
                return "MISSING"
            if claim_token is not None and (
                str(row["delivery_state"]) != "IN_FLIGHT"
                or str(row["claim_token"] or "") != str(claim_token)
                or (claim_gen is not None and int(row["claim_gen"] or 0) != int(claim_gen))
            ):
                return "STALE_CLAIM"
            attempts = int(row["attempts"])
            max_attempts = int(row["max_attempts"])
            if permanent or attempts >= max_attempts:
                new_state = "DEAD_LETTER"
                next_at = ts
            else:
                new_state = "RETRY"
                backoff = float(retry_delay) if retry_delay is not None else min(60.0, float(2 ** min(attempts, 6)))
                next_at = ts + max(0.5, backoff)
            if claim_token is not None and claim_gen is not None:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = ?,
                        next_attempt_at = ?,
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = ?
                    WHERE delivery_id = ? AND delivery_state = 'IN_FLIGHT' AND claim_token = ? AND claim_gen = ?
                    """,
                    (new_state, next_at, str(error)[:240], str(delivery_id), str(claim_token), int(claim_gen)),
                )
                if cur.rowcount != 1:
                    return "STALE_CLAIM"
            elif claim_token is not None:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = ?,
                        next_attempt_at = ?,
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = ?
                    WHERE delivery_id = ? AND delivery_state = 'IN_FLIGHT' AND claim_token = ?
                    """,
                    (new_state, next_at, str(error)[:240], str(delivery_id), str(claim_token)),
                )
                if cur.rowcount != 1:
                    return "STALE_CLAIM"
            else:
                con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = ?,
                        next_attempt_at = ?,
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = ?
                    WHERE delivery_id = ?
                    """,
                    (new_state, next_at, str(error)[:240], str(delivery_id)),
                )
            return new_state

        return str(self._with_conn(True, _op))

    def mark_delivery_cancelled(
        self,
        delivery_id: str,
        reason: str = "unsubscribed",
        *,
        claim_token: str | None = None,
        claim_gen: int | None = None,
    ) -> bool:
        def _op(con: sqlite3.Connection) -> bool:
            if claim_token is not None and claim_gen is not None:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'CANCELLED',
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = ?
                    WHERE delivery_id = ? AND delivery_state = 'IN_FLIGHT' AND claim_token = ? AND claim_gen = ?
                    """,
                    (str(reason)[:160], str(delivery_id), str(claim_token), int(claim_gen)),
                )
            elif claim_token is not None:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'CANCELLED',
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = ?
                    WHERE delivery_id = ? AND delivery_state = 'IN_FLIGHT' AND claim_token = ?
                    """,
                    (str(reason)[:160], str(delivery_id), str(claim_token)),
                )
            else:
                cur = con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'CANCELLED',
                        lease_expires_at = NULL,
                        claim_token = NULL,
                        last_error = ?
                    WHERE delivery_id = ?
                    """,
                    (str(reason)[:160], str(delivery_id)),
                )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    # -------------------------------------------------------- P1-8 Persistent Update Inbox, Side-Effect Journal & Leases
    def record_side_effect_once(
        self,
        effect_key: str,
        update_id: int,
        *,
        now: float | None = None,
    ) -> bool:
        """Legacy helper: atomically insert a completed side effect once."""
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> bool:
            cur = con.execute(
                """
                INSERT OR IGNORE INTO side_effect_journal(
                    effect_key, update_id, created_at, status, phase_data, updated_at
                ) VALUES(?, ?, ?, 'COMPLETED', '{}', ?)
                """,
                (str(effect_key), int(update_id), ts, ts),
            )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    _SIDE_EFFECT_TRANSITIONS: dict[str, set[str]] = {
        "CLAIMED": {"CLAIMED", "DESKTOP_ROTATED", "ROTATED_PENDING_REPLY"},
        "DESKTOP_ROTATED": {"DESKTOP_ROTATED", "ROTATED_PENDING_REPLY"},
        "ROTATED_PENDING_REPLY": {"ROTATED_PENDING_REPLY", "CLAIMED", "COMPLETED"},
        "COMPLETED": set(),
    }

    def claim_side_effect(
        self,
        effect_key: str,
        update_id: int,
        *,
        lease_seconds: float = 30.0,
        initial_phase_data: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Claim or resume a crash-recoverable phased side effect (e.g., `/kick_web` dual-key rotation).

        Note on legacy migration:
          - Rows migrated from pre-v1.1.2 `side_effect_journal` have `status='LEGACY_UNVERIFIED'` because
            v1.1.1 inserted them BEFORE rotation and therefore cannot prove completion. They are treated
            as unverified and resumed from `CLAIMED`.
        """
        ts = float(time.time() if now is None else now)
        lease_until = ts + max(0.5, float(lease_seconds))
        init_data = dict(initial_phase_data) if isinstance(initial_phase_data, dict) else {}

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            row = con.execute(
                "SELECT * FROM side_effect_journal WHERE effect_key = ?",
                (str(effect_key),),
            ).fetchone()
            if row is None:
                tok = new_id("se-")
                con.execute(
                    """
                    INSERT INTO side_effect_journal(
                        effect_key, update_id, created_at, status, phase_data,
                        owner_token, lease_expires_at, updated_at, last_error
                    ) VALUES(?, ?, ?, 'CLAIMED', ?, ?, ?, ?, NULL)
                    """,
                    (str(effect_key), int(update_id), ts, json.dumps(init_data, ensure_ascii=False), tok, lease_until, ts),
                )
                return {
                    "action": "RUN",
                    "status": "CLAIMED",
                    "phase_data": init_data,
                    "owner_token": tok,
                }
            status = str(row["status"] or "LEGACY_UNVERIFIED")
            try:
                phase_data = json.loads(row["phase_data"] or "{}")
                if not isinstance(phase_data, dict):
                    phase_data = {}
            except ValueError:
                phase_data = {}
            if status == "COMPLETED":
                return {
                    "action": "ALREADY_COMPLETED",
                    "status": "COMPLETED",
                    "phase_data": phase_data,
                    "owner_token": None,
                }
            cur_tok = row["owner_token"]
            cur_exp = row["lease_expires_at"]
            if cur_tok and cur_exp is not None and float(cur_exp) > ts:
                return {
                    "action": "IN_PROGRESS",
                    "status": status,
                    "phase_data": phase_data,
                    "owner_token": None,
                }
            next_status = "CLAIMED" if status == "LEGACY_UNVERIFIED" else status
            for k, v in init_data.items():
                phase_data.setdefault(k, v)
            tok = new_id("se-")
            con.execute(
                """
                UPDATE side_effect_journal
                SET status = ?, phase_data = ?, owner_token = ?, lease_expires_at = ?, updated_at = ?
                WHERE effect_key = ? AND status != 'COMPLETED'
                """,
                (next_status, json.dumps(phase_data, ensure_ascii=False), tok, lease_until, ts, str(effect_key)),
            )
            return {
                "action": "RESUME",
                "status": next_status,
                "phase_data": phase_data,
                "owner_token": tok,
            }

        return self._with_conn(True, _op)

    def advance_side_effect(
        self,
        effect_key: str,
        owner_token: str,
        new_status: str,
        *,
        phase_patch: dict[str, Any] | None = None,
        last_error: str | None = None,
        release_lease: bool = False,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> bool:
        """Atomically advance a phased side effect ONLY if caller holds a valid, unexpired `owner_token`
        AND `(current_status -> new_status)` is an explicitly allowed state transition.
        """
        ts = float(time.time() if now is None else now)
        target_status = str(new_status)
        done = (target_status == "COMPLETED")
        next_tok = None if (done or release_lease) else str(owner_token)
        next_exp = None if (done or release_lease) else (ts + max(0.5, float(lease_seconds)))

        def _op(con: sqlite3.Connection) -> bool:
            row = con.execute(
                "SELECT status, phase_data, owner_token, lease_expires_at FROM side_effect_journal WHERE effect_key = ?",
                (str(effect_key),),
            ).fetchone()
            if row is None:
                return False
            cur_status = str(row["status"] or "")
            if cur_status == "COMPLETED" or str(row["owner_token"] or "") != str(owner_token):
                return False
            cur_exp = row["lease_expires_at"]
            if cur_exp is None or float(cur_exp) <= ts:
                return False
            allowed_next = self._SIDE_EFFECT_TRANSITIONS.get(cur_status, set())
            if target_status not in allowed_next:
                return False
            try:
                cur_data = json.loads(row["phase_data"] or "{}")
                if not isinstance(cur_data, dict):
                    cur_data = {}
            except ValueError:
                cur_data = {}
            if phase_patch:
                cur_data.update(phase_patch)
            cur = con.execute(
                """
                UPDATE side_effect_journal
                SET status = ?,
                    phase_data = ?,
                    owner_token = ?,
                    lease_expires_at = ?,
                    updated_at = ?,
                    last_error = ?
                WHERE effect_key = ?
                  AND owner_token = ?
                  AND status = ?
                  AND lease_expires_at IS NOT NULL
                  AND lease_expires_at > ?
                """,
                (
                    target_status,
                    json.dumps(cur_data, ensure_ascii=False),
                    next_tok,
                    next_exp,
                    ts,
                    str(last_error)[:240] if last_error else None,
                    str(effect_key),
                    str(owner_token),
                    cur_status,
                    ts,
                ),
            )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def get_side_effect(self, effect_key: str) -> dict[str, Any] | None:
        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            row = con.execute(
                "SELECT * FROM side_effect_journal WHERE effect_key = ?",
                (str(effect_key),),
            ).fetchone()
            if row is None:
                return None
            out = dict(row)
            try:
                out["phase_data"] = json.loads(out.get("phase_data") or "{}")
            except ValueError:
                out["phase_data"] = {}
            return out

        return self._with_conn(False, _op)

    def prune_update_inbox(
        self,
        *,
        done_retention_sec: float | None = None,
        dead_letter_retention_sec: float | None = None,
        now: float | None = None,
    ) -> dict[str, int]:
        """Prune aged DONE and DEAD_LETTER inbox rows & aged COMPLETED side-effect journal entries."""
        ts = float(time.time() if now is None else now)
        done_ttl = (
            float(done_retention_sec)
            if done_retention_sec is not None
            else float(os.environ.get("VEDAX_INBOX_DONE_RETENTION_SEC") or DEFAULT_INBOX_DONE_RETENTION_SEC)
        )
        dlq_ttl = (
            float(dead_letter_retention_sec)
            if dead_letter_retention_sec is not None
            else float(os.environ.get("VEDAX_INBOX_DLQ_RETENTION_SEC") or DEFAULT_INBOX_DLQ_RETENTION_SEC)
        )

        def _op(con: sqlite3.Connection) -> dict[str, int]:
            c_done = con.execute(
                "DELETE FROM update_inbox WHERE state = 'DONE' AND COALESCE(processed_at, received_at) <= ?",
                (ts - max(0.0, done_ttl),),
            ).rowcount or 0
            c_dlq = con.execute(
                "DELETE FROM update_inbox WHERE state = 'DEAD_LETTER' AND received_at <= ?",
                (ts - max(0.0, dlq_ttl),),
            ).rowcount or 0
            c_fx = con.execute(
                "DELETE FROM side_effect_journal WHERE status = 'COMPLETED' AND created_at <= ?",
                (ts - max(done_ttl, dlq_ttl),),
            ).rowcount or 0
            return {"done_pruned": int(c_done), "dead_letter_pruned": int(c_dlq), "effects_pruned": int(c_fx)}

        return self._with_conn(True, _op)

    def persist_updates(
        self,
        updates: list[dict[str, Any]],
        *,
        source: str = "polling",
        now: float | None = None,
    ) -> list[int]:
        """Atomically persist minimized Telegram updates BEFORE advancing offset or replying 200.

        Returns list of newly inserted update_ids (duplicates are ignored idempotently).
        """
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> list[int]:
            inserted: list[int] = []
            for item in updates:
                if not isinstance(item, dict) or "update_id" not in item:
                    continue
                minimal = sanitize_update_for_inbox(item)
                uid = int(minimal["update_id"])
                payload = json.dumps(minimal, ensure_ascii=False)
                cur = con.execute(
                    """
                    INSERT OR IGNORE INTO update_inbox(
                        update_id, payload_json, source, state, attempts, max_attempts,
                        next_attempt_at, lease_expires_at, claim_token, claim_gen,
                        last_error, received_at, processed_at
                    ) VALUES (?, ?, ?, 'RECEIVED', 0, 5, ?, NULL, NULL, 0, NULL, ?, NULL)
                    """,
                    (uid, payload, str(source), ts, ts),
                )
                if cur.rowcount == 1:
                    inserted.append(uid)
            return inserted

        return self._with_conn(True, _op)

    def claim_pending_updates(
        self,
        *,
        limit: int = 20,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Reclaim crashed PROCESSING updates and claim due RECEIVED/FAILED updates with fencing token."""
        ts = float(time.time() if now is None else now)
        lease_until = ts + max(0.2, float(lease_seconds))

        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            con.execute(
                """
                UPDATE update_inbox
                SET state = CASE WHEN attempts >= max_attempts THEN 'DEAD_LETTER' ELSE 'FAILED' END,
                    next_attempt_at = ?,
                    lease_expires_at = NULL,
                    claim_token = NULL,
                    last_error = COALESCE(last_error, 'processing_lease_expired')
                WHERE state = 'PROCESSING'
                  AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
                """,
                (ts, ts),
            )
            rows = con.execute(
                """
                SELECT update_id, payload_json, source, attempts, max_attempts, claim_gen
                FROM update_inbox
                WHERE state IN ('RECEIVED', 'FAILED')
                  AND next_attempt_at <= ?
                ORDER BY update_id ASC
                LIMIT ?
                """,
                (ts, int(limit)),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                uid = int(r["update_id"])
                next_att = int(r["attempts"]) + 1
                next_gen = int(r["claim_gen"] or 0) + 1
                tok = new_id("uclm-")
                con.execute(
                    """
                    UPDATE update_inbox
                    SET state = 'PROCESSING', attempts = ?, lease_expires_at = ?,
                        claim_token = ?, claim_gen = ?
                    WHERE update_id = ?
                    """,
                    (next_att, lease_until, tok, next_gen, uid),
                )
                out.append({
                    "update_id": uid,
                    "payload": json.loads(r["payload_json"]),
                    "source": str(r["source"]),
                    "attempts": next_att,
                    "max_attempts": int(r["max_attempts"]),
                    "claim_token": tok,
                    "claim_gen": next_gen,
                    "lease_expires_at": lease_until,
                })
            return out

        return self._with_conn(True, _op)

    def verify_and_renew_update_claim(
        self,
        update_id: int,
        claim_token: str,
        claim_gen: int,
        *,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> bool:
        """Atomically verify PROCESSING ownership (token + generation + unexpired lease) and extend lease."""
        ts = float(time.time() if now is None else now)
        lease_until = ts + max(0.2, float(lease_seconds))

        def _op(con: sqlite3.Connection) -> bool:
            cur = con.execute(
                """
                UPDATE update_inbox
                SET lease_expires_at = ?
                WHERE update_id = ?
                  AND state = 'PROCESSING'
                  AND claim_token = ?
                  AND claim_gen = ?
                  AND lease_expires_at IS NOT NULL
                  AND lease_expires_at > ?
                """,
                (lease_until, int(update_id), str(claim_token), int(claim_gen), ts),
            )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def renew_update_lease(
        self,
        update_id: int,
        claim_token: str,
        *,
        claim_gen: int | None = None,
        lease_seconds: float = 30.0,
        now: float | None = None,
    ) -> bool:
        """Renew PROCESSING lease ONLY if caller still owns an unexpired fencing token (+ generation)."""
        ts = float(time.time() if now is None else now)
        lease_until = ts + max(0.2, float(lease_seconds))

        def _op(con: sqlite3.Connection) -> bool:
            if claim_gen is not None:
                cur = con.execute(
                    """
                    UPDATE update_inbox
                    SET lease_expires_at = ?
                    WHERE update_id = ?
                      AND state = 'PROCESSING'
                      AND claim_token = ?
                      AND claim_gen = ?
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    """,
                    (lease_until, int(update_id), str(claim_token), int(claim_gen), ts),
                )
            else:
                cur = con.execute(
                    """
                    UPDATE update_inbox
                    SET lease_expires_at = ?
                    WHERE update_id = ?
                      AND state = 'PROCESSING'
                      AND claim_token = ?
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at > ?
                    """,
                    (lease_until, int(update_id), str(claim_token), ts),
                )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def mark_update_done(
        self,
        update_id: int,
        *,
        claim_token: str | None = None,
        claim_gen: int | None = None,
        now: float | None = None,
    ) -> bool:
        """Mark update DONE with token + generation fencing check and immediately scrub payload at rest."""
        ts = float(time.time() if now is None else now)
        scrubbed = json.dumps({"update_id": int(update_id), "redacted": True})

        def _op(con: sqlite3.Connection) -> bool:
            if claim_token is not None and claim_gen is not None:
                cur = con.execute(
                    """
                    UPDATE update_inbox
                    SET state = 'DONE', payload_json = ?, processed_at = ?,
                        lease_expires_at = NULL, claim_token = NULL, last_error = NULL
                    WHERE update_id = ? AND state = 'PROCESSING' AND claim_token = ? AND claim_gen = ?
                    """,
                    (scrubbed, ts, int(update_id), str(claim_token), int(claim_gen)),
                )
            elif claim_token is not None:
                cur = con.execute(
                    """
                    UPDATE update_inbox
                    SET state = 'DONE', payload_json = ?, processed_at = ?,
                        lease_expires_at = NULL, claim_token = NULL, last_error = NULL
                    WHERE update_id = ? AND state = 'PROCESSING' AND claim_token = ?
                    """,
                    (scrubbed, ts, int(update_id), str(claim_token)),
                )
            else:
                cur = con.execute(
                    """
                    UPDATE update_inbox
                    SET state = 'DONE', payload_json = ?, processed_at = ?,
                        lease_expires_at = NULL, claim_token = NULL, last_error = NULL
                    WHERE update_id = ?
                    """,
                    (scrubbed, ts, int(update_id)),
                )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def mark_update_failed(
        self,
        update_id: int,
        error: str,
        *,
        claim_token: str | None = None,
        claim_gen: int | None = None,
        permanent: bool = False,
        retry_delay: float | None = None,
        now: float | None = None,
    ) -> str:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> str:
            row = con.execute(
                "SELECT attempts, max_attempts, state, claim_token, claim_gen FROM update_inbox WHERE update_id = ?",
                (int(update_id),),
            ).fetchone()
            if not row:
                return "MISSING"
            if claim_token is not None and (
                str(row["state"]) != "PROCESSING"
                or str(row["claim_token"] or "") != str(claim_token)
                or (claim_gen is not None and int(row["claim_gen"] or 0) != int(claim_gen))
            ):
                return "STALE_CLAIM"
            attempts = int(row["attempts"])
            max_attempts = int(row["max_attempts"])
            if permanent or attempts >= max_attempts:
                new_state = "DEAD_LETTER"
                next_at = ts
            else:
                new_state = "FAILED"
                delay = float(retry_delay) if retry_delay is not None else min(30.0, float(2 ** min(attempts, 5)))
                next_at = ts + max(0.5, delay)
            if claim_token is not None and claim_gen is not None:
                cur = con.execute(
                    """
                    UPDATE update_inbox
                    SET state = ?, next_attempt_at = ?, lease_expires_at = NULL,
                        claim_token = NULL, last_error = ?
                    WHERE update_id = ? AND state = 'PROCESSING' AND claim_token = ? AND claim_gen = ?
                    """,
                    (new_state, next_at, str(error)[:240], int(update_id), str(claim_token), int(claim_gen)),
                )
                if cur.rowcount != 1:
                    return "STALE_CLAIM"
            elif claim_token is not None:
                cur = con.execute(
                    """
                    UPDATE update_inbox
                    SET state = ?, next_attempt_at = ?, lease_expires_at = NULL,
                        claim_token = NULL, last_error = ?
                    WHERE update_id = ? AND state = 'PROCESSING' AND claim_token = ?
                    """,
                    (new_state, next_at, str(error)[:240], int(update_id), str(claim_token)),
                )
                if cur.rowcount != 1:
                    return "STALE_CLAIM"
            else:
                con.execute(
                    """
                    UPDATE update_inbox
                    SET state = ?, next_attempt_at = ?, lease_expires_at = NULL,
                        claim_token = NULL, last_error = ?
                    WHERE update_id = ?
                    """,
                    (new_state, next_at, str(error)[:240], int(update_id)),
                )
            return new_state

        return str(self._with_conn(True, _op))

    def get_update_record(self, update_id: int) -> dict[str, Any] | None:
        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            row = con.execute("SELECT * FROM update_inbox WHERE update_id = ?", (int(update_id),)).fetchone()
            return dict(row) if row else None

        return self._with_conn(False, _op)

    def get_lease(self, lease_name: str) -> dict[str, Any] | None:
        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            row = con.execute("SELECT * FROM bot_leases WHERE lease_name = ?", (str(lease_name),)).fetchone()
            return dict(row) if row else None

        return self._with_conn(False, _op)

    # -------------------------------------------------------- P1-8 / v1.1.3 Single-Consumer Lease & Atomic Checkpoint
    def acquire_lease_with_gen(
        self,
        lease_name: str,
        owner_id: str,
        *,
        ttl_seconds: float = 45.0,
        now: float | None = None,
    ) -> tuple[bool, int]:
        """Acquire/renew a lease. A same-host dead owner is taken over immediately.

        Without liveness detection a clean systemd restart had to wait for the full
        lease TTL before the new process could start.
        """
        """Acquire or renew an exclusive consumer lease, returning `(acquired, lease_gen)`."""
        ts = float(time.time() if now is None else now)
        exp = ts + max(0.2, float(ttl_seconds))

        def _op(con: sqlite3.Connection) -> tuple[bool, int]:
            row = con.execute(
                "SELECT owner_id, expires_at, lease_gen FROM bot_leases WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            if row is None:
                con.execute(
                    "INSERT INTO bot_leases(lease_name, owner_id, acquired_at, heartbeat_at, expires_at, lease_gen) VALUES(?, ?, ?, ?, ?, 1)",
                    (str(lease_name), str(owner_id), ts, ts, exp),
                )
                return True, 1
            same_owner = (str(row["owner_id"]) == str(owner_id))
            expired = (float(row["expires_at"]) <= ts)
            dead_owner = False
            if not same_owner and not expired:
                dead_owner = not _lease_owner_alive(str(row["owner_id"]))
            cur_gen = int(row["lease_gen"] or 1)
            if same_owner or expired or dead_owner:
                takeover = (not same_owner) or expired or dead_owner
                next_gen = cur_gen + (1 if takeover else 0)
                if takeover:
                    con.execute(
                        "UPDATE bot_leases SET owner_id = ?, acquired_at = ?, heartbeat_at = ?, expires_at = ?, lease_gen = ? WHERE lease_name = ?",
                        (str(owner_id), ts, ts, exp, next_gen, str(lease_name)),
                    )
                else:
                    con.execute(
                        "UPDATE bot_leases SET heartbeat_at = ?, expires_at = ? WHERE lease_name = ?",
                        (ts, exp, str(lease_name)),
                    )
                return True, next_gen
            return False, cur_gen

        return self._with_conn(True, _op)

    def acquire_lease(
        self,
        lease_name: str,
        owner_id: str,
        *,
        ttl_seconds: float = 45.0,
        now: float | None = None,
    ) -> bool:
        """Acquire or renew an exclusive consumer lease. Returns False if held by another live owner."""
        ok, _ = self.acquire_lease_with_gen(lease_name, owner_id, ttl_seconds=ttl_seconds, now=now)
        return bool(ok)

    def verify_lease(
        self,
        lease_name: str,
        owner_id: str,
        *,
        lease_gen: int | None = None,
        now: float | None = None,
    ) -> bool:
        """Return True ONLY if `owner_id` (and optional `lease_gen`) currently holds an UNEXPIRED lease."""
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> bool:
            row = con.execute(
                "SELECT owner_id, expires_at, lease_gen FROM bot_leases WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            return (
                row is not None
                and str(row["owner_id"]) == str(owner_id)
                and float(row["expires_at"]) > ts
                and (lease_gen is None or int(row["lease_gen"] or 0) == int(lease_gen))
            )

        return bool(self._with_conn(False, _op))

    def renew_lease(
        self,
        lease_name: str,
        owner_id: str,
        *,
        lease_gen: int | None = None,
        ttl_seconds: float = 45.0,
        now: float | None = None,
    ) -> bool:
        """Extend an active lease ONLY if `owner_id` (+ optional `lease_gen`) STILL holds an UNEXPIRED lease.

        Unlike `acquire_lease()`, refuses to silently re-acquire an expired lease!
        """
        ts = float(time.time() if now is None else now)
        exp = ts + max(0.2, float(ttl_seconds))

        def _op(con: sqlite3.Connection) -> bool:
            if lease_gen is not None:
                cur = con.execute(
                    """
                    UPDATE bot_leases
                    SET heartbeat_at = ?, expires_at = ?
                    WHERE lease_name = ? AND owner_id = ? AND lease_gen = ? AND expires_at > ?
                    """,
                    (ts, exp, str(lease_name), str(owner_id), int(lease_gen), ts),
                )
            else:
                cur = con.execute(
                    """
                    UPDATE bot_leases
                    SET heartbeat_at = ?, expires_at = ?
                    WHERE lease_name = ? AND owner_id = ? AND expires_at > ?
                    """,
                    (ts, exp, str(lease_name), str(owner_id), ts),
                )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def prepare_v112_rollback(
        self,
        archive_db_path: str,
        *,
        allow_normalize_legacy_unverified: bool = False,
        allow_reset_in_progress: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Controlled, auditable SQLite state preparation before rolling back code from v1.1.5 to v1.1.2 (F07 + N04).

        1. Enforces `checkpoint_wal_strict('TRUNCATE')` so no active writer can race.
        2. Archives a full byte-for-byte backup of `state.sqlite3` to `archive_db_path` before any mutation.
        3. Detects `LEGACY_UNVERIFIED` rows AND active/intermediate in-progress `side_effect_journal` rows.
        4. Fails closed unless explicit boolean flags permit resetting them cleanly to unleased `CLAIMED`.
        """
        import shutil

        ts = float(time.time() if now is None else now)
        self.checkpoint_wal_strict("TRUNCATE")
        parent = os.path.dirname(os.path.abspath(archive_db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        shutil.copy2(self.db_path, archive_db_path)

        def _op(con: sqlite3.Connection) -> tuple[list[str], int, list[str], int]:
            leg_rows = con.execute(
                "SELECT effect_key FROM side_effect_journal WHERE status = 'LEGACY_UNVERIFIED' ORDER BY effect_key ASC"
            ).fetchall()
            leg_keys = [str(r["effect_key"]) for r in leg_rows]
            inp_rows = con.execute(
                """
                SELECT effect_key, status, owner_token, lease_expires_at, last_error
                FROM side_effect_journal
                WHERE status IN ('CLAIMED', 'DESKTOP_ROTATED', 'ROTATED_PENDING_REPLY')
                ORDER BY effect_key ASC
                """
            ).fetchall()
            unprepared_inp_keys = [
                str(r["effect_key"])
                for r in inp_rows
                if not (
                    str(r["status"] or "") == "CLAIMED"
                    and r["owner_token"] is None
                    and r["lease_expires_at"] is None
                    and str(r["last_error"] or "") in self._V112_PREPARED_SIDE_EFFECT_MARKERS
                )
            ]
            if not leg_keys and not unprepared_inp_keys:
                return [], 0, [], 0
            if leg_keys and not allow_normalize_legacy_unverified:
                raise StateStoreError(
                    f"v1.1.2 rollback blocked: {len(leg_keys)} LEGACY_UNVERIFIED side_effect_journal row(s) "
                    "would silently no-op in v1.1.2; archive verified and pass allow_normalize_legacy_unverified=True"
                )
            if unprepared_inp_keys and not allow_reset_in_progress:
                raise StateStoreError(
                    f"v1.1.2 rollback blocked: {len(unprepared_inp_keys)} in-progress side_effect_journal row(s) "
                    "would skip phase consistency in v1.1.2; archive verified and pass allow_reset_in_progress=True"
                )
            leg_cnt = 0
            if leg_keys:
                cur_leg = con.execute(
                    """
                    UPDATE side_effect_journal
                    SET status = 'CLAIMED',
                        phase_data = '{}',
                        owner_token = NULL,
                        lease_expires_at = NULL,
                        updated_at = ?,
                        last_error = 'normalized_from_legacy_unverified_for_v112_rollback'
                    WHERE status = 'LEGACY_UNVERIFIED'
                    """,
                    (ts,),
                )
                leg_cnt = int(cur_leg.rowcount or 0)
            inp_cnt = 0
            if unprepared_inp_keys:
                placeholders = ",".join("?" for _ in unprepared_inp_keys)
                cur_inp = con.execute(
                    f"""
                    UPDATE side_effect_journal
                    SET status = 'CLAIMED',
                        phase_data = '{{}}',
                        owner_token = NULL,
                        lease_expires_at = NULL,
                        updated_at = ?,
                        last_error = 'normalized_for_v112_rollback'
                    WHERE effect_key IN ({placeholders})
                    """,
                    [ts, *unprepared_inp_keys],
                )
                inp_cnt = int(cur_inp.rowcount or 0)
            return leg_keys, leg_cnt, unprepared_inp_keys, inp_cnt

        normalized_keys, count, reset_inp_keys, reset_inp_count = self._with_conn(True, _op)
        self.checkpoint_wal_strict("TRUNCATE")
        return {
            "archive_db_path": archive_db_path,
            "normalized_effect_keys": normalized_keys,
            "normalized_count": count,
            "reset_in_progress_effect_keys": reset_inp_keys,
            "reset_in_progress_count": reset_inp_count,
        }

    def get_poller_checkpoint(self, lease_name: str = "veda_bot_poller") -> dict[str, Any] | None:
        """Return authoritative persisted poller offset checkpoint (or None if never committed)."""
        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            row = con.execute(
                "SELECT * FROM poller_checkpoints WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            return dict(row) if row else None

        return self._with_conn(False, _op)

    def init_poller_checkpoint_if_missing(
        self,
        lease_name: str,
        initial_offset: int,
        *,
        owner_id: str = "migration",
        now: float | None = None,
    ) -> int:
        """Transactionally seed `poller_checkpoints` ONLY if no authoritative row exists yet (F01).

        If an authoritative row already exists, NEVER overwrites or raises it from legacy OFFSET_FILE;
        always returns the authoritative `next_offset` stored in SQLite.
        """
        ts = float(time.time() if now is None else now)
        init_off = max(0, int(initial_offset))

        def _op(con: sqlite3.Connection) -> int:
            con.execute(
                """
                INSERT OR IGNORE INTO poller_checkpoints(lease_name, next_offset, owner_id, lease_gen, updated_at)
                VALUES(?, ?, ?, 0, ?)
                """,
                (str(lease_name), init_off, str(owner_id), ts),
            )
            row = con.execute(
                "SELECT next_offset FROM poller_checkpoints WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            return int(row["next_offset"]) if row is not None else init_off

        return int(self._with_conn(True, _op))

    def persist_updates_and_advance_checkpoint(
        self,
        lease_name: str,
        updates: list[dict[str, Any]],
        next_offset: int,
        *,
        source: str = "polling",
        owner_id: str = "direct",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically persist updates to `update_inbox` AND monotonically advance `poller_checkpoints`
        in ONE `BEGIN IMMEDIATE` transaction (for direct/unleased `handle()` callers, F01).
        """
        ts = float(time.time() if now is None else now)
        want_off = max(0, int(next_offset))

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            cprow = con.execute(
                "SELECT next_offset, lease_gen FROM poller_checkpoints WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            prev_off = int(cprow["next_offset"]) if cprow is not None else 0
            prev_gen = int(cprow["lease_gen"]) if cprow is not None else 0

            # N05: Enforce lease fencing even on direct/unleased calls when another active owner holds lease!
            lrow = con.execute(
                "SELECT owner_id, expires_at FROM bot_leases WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            if (
                lrow is not None
                and lrow["expires_at"] is not None
                and float(lrow["expires_at"]) > ts
                and str(lrow["owner_id"] or "") != str(owner_id)
            ):
                return {
                    "committed": False,
                    "reason": "LEASE_HELD_BY_OTHER",
                    "active_owner": str(lrow["owner_id"] or ""),
                    "inserted_ids": [],
                    "committed_offset": prev_off,
                }

            inserted: list[int] = []
            for item in updates:
                if not isinstance(item, dict) or "update_id" not in item:
                    continue
                minimal = sanitize_update_for_inbox(item)
                uid = int(minimal["update_id"])
                payload = json.dumps(minimal, ensure_ascii=False)
                cur = con.execute(
                    """
                    INSERT OR IGNORE INTO update_inbox(
                        update_id, payload_json, source, state, attempts, max_attempts,
                        next_attempt_at, lease_expires_at, claim_token, claim_gen,
                        last_error, received_at, processed_at
                    ) VALUES (?, ?, ?, 'RECEIVED', 0, 5, ?, NULL, NULL, 0, NULL, ?, NULL)
                    """,
                    (uid, payload, str(source), ts, ts),
                )
                if cur.rowcount == 1:
                    inserted.append(uid)

            final_off = max(prev_off, want_off)
            con.execute(
                """
                INSERT INTO poller_checkpoints(lease_name, next_offset, owner_id, lease_gen, updated_at)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(lease_name) DO UPDATE SET
                    next_offset = MAX(next_offset, excluded.next_offset),
                    owner_id = excluded.owner_id,
                    updated_at = excluded.updated_at
                """,
                (str(lease_name), final_off, str(owner_id), prev_gen, ts),
            )
            return {"committed": True, "inserted_ids": inserted, "committed_offset": final_off}

        return self._with_conn(True, _op)

    def commit_poller_batch_atomic(
        self,
        lease_name: str,
        owner_id: str,
        lease_gen: int,
        updates: list[dict[str, Any]],
        next_offset: int,
        *,
        source: str = "polling",
        ttl_seconds: float = 60.0,
        now: float | None = None,
        before_commit_hook: Any = None,
    ) -> dict[str, Any]:
        """Atomically verify poller lease ownership + generation, persist updates into `update_inbox`,
        and monotonically advance `poller_checkpoints.next_offset` in ONE SQLite `BEGIN IMMEDIATE` transaction.

        Guarantees:
          - If lease expired or another owner took over (different `owner_id` or `lease_gen`),
            ZERO updates are persisted and `poller_checkpoints` is untouched (`committed=False, reason='LEASE_LOST'`).
          - `poller_checkpoints.next_offset` is strictly monotonic (`MAX(existing, next_offset)`).
          - If DB write fails or `before_commit_hook` raises, entire transaction rolls back atomically.
        """
        ts = float(time.time() if now is None else now)
        exp = ts + max(0.2, float(ttl_seconds))
        want_off = max(0, int(next_offset))

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            lrow = con.execute(
                "SELECT owner_id, expires_at, lease_gen FROM bot_leases WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            if (
                lrow is None
                or str(lrow["owner_id"]) != str(owner_id)
                or int(lrow["lease_gen"] or 0) != int(lease_gen)
                or float(lrow["expires_at"]) <= ts
            ):
                return {"committed": False, "reason": "LEASE_LOST", "inserted_ids": [], "committed_offset": None}

            cprow = con.execute(
                "SELECT next_offset, lease_gen FROM poller_checkpoints WHERE lease_name = ?",
                (str(lease_name),),
            ).fetchone()
            prev_off = int(cprow["next_offset"]) if cprow is not None else 0
            prev_gen = int(cprow["lease_gen"]) if cprow is not None else 0
            if prev_gen > int(lease_gen):
                return {"committed": False, "reason": "LEASE_LOST", "inserted_ids": [], "committed_offset": prev_off}

            inserted: list[int] = []
            for item in updates:
                if not isinstance(item, dict) or "update_id" not in item:
                    continue
                minimal = sanitize_update_for_inbox(item)
                uid = int(minimal["update_id"])
                payload = json.dumps(minimal, ensure_ascii=False)
                cur = con.execute(
                    """
                    INSERT OR IGNORE INTO update_inbox(
                        update_id, payload_json, source, state, attempts, max_attempts,
                        next_attempt_at, lease_expires_at, claim_token, claim_gen,
                        last_error, received_at, processed_at
                    ) VALUES (?, ?, ?, 'RECEIVED', 0, 5, ?, NULL, NULL, 0, NULL, ?, NULL)
                    """,
                    (uid, payload, str(source), ts, ts),
                )
                if cur.rowcount == 1:
                    inserted.append(uid)

            final_off = max(prev_off, want_off)
            con.execute(
                """
                INSERT INTO poller_checkpoints(lease_name, next_offset, owner_id, lease_gen, updated_at)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(lease_name) DO UPDATE SET
                    next_offset = MAX(next_offset, excluded.next_offset),
                    owner_id = excluded.owner_id,
                    lease_gen = excluded.lease_gen,
                    updated_at = excluded.updated_at
                """,
                (str(lease_name), final_off, str(owner_id), int(lease_gen), ts),
            )
            con.execute(
                """
                UPDATE bot_leases
                SET heartbeat_at = ?, expires_at = ?
                WHERE lease_name = ? AND owner_id = ? AND lease_gen = ?
                """,
                (ts, exp, str(lease_name), str(owner_id), int(lease_gen)),
            )
            if before_commit_hook is not None:
                before_commit_hook()
            return {
                "committed": True,
                "reason": "OK",
                "inserted_ids": inserted,
                "committed_offset": final_off,
                "lease_gen": int(lease_gen),
            }

        return self._with_conn(True, _op)

    def release_lease(self, lease_name: str, owner_id: str) -> None:
        def _op(con: sqlite3.Connection) -> None:
            con.execute(
                "DELETE FROM bot_leases WHERE lease_name = ? AND owner_id = ?",
                (str(lease_name), str(owner_id)),
            )

        self._with_conn(True, _op)

    # -------------------------------------------------------- v1.1.6 RBAC, Approvals & Confirmations
    @staticmethod
    def _is_valid_uid(val: Any) -> bool:
        return not isinstance(val, bool) and isinstance(val, int) and val > 0

    def _append_role_audit(
        self,
        con: sqlite3.Connection,
        ts: float,
        actor_user_id: int,
        target_user_id: int,
        event_type: str,
        *,
        grant_id: str = "",
        request_id: str = "",
        detail: dict[str, Any] | None = None,
    ) -> str:
        aid = "aud_" + secrets.token_urlsafe(12)
        safe_detail: dict[str, Any] = {}
        if isinstance(detail, dict):
            for k, v in detail.items():
                ks = str(k)[:48]
                if any(s in ks.lower() for s in ("token", "secret", "cookie", "key", "password", "challenge")):
                    continue
                if isinstance(v, str):
                    safe_detail[ks] = v[:180]
                elif isinstance(v, (int, float, bool)) or v is None:
                    safe_detail[ks] = v
                else:
                    safe_detail[ks] = str(v)[:180]
        con.execute(
            """
            INSERT INTO role_audit_log(audit_id, ts, actor_user_id, target_user_id, event_type, grant_id, request_id, detail_json)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                aid,
                float(ts),
                int(actor_user_id),
                int(target_user_id),
                str(event_type)[:64],
                str(grant_id or "")[:64],
                str(request_id or "")[:80],
                json.dumps(safe_detail, ensure_ascii=False),
            ),
        )
        return aid

    def _bump_user_role_in_tx(
        self,
        con: sqlite3.Connection,
        user_id: int,
        role: str,
        *,
        ts: float,
        actor_user_id: int,
        banned: int = 0,
        username: str = "",
        note: str = "",
        preserve_existing_role: bool = False,
    ) -> int:
        row = con.execute(
            "SELECT role, role_version, username FROM user_roles WHERE user_id = ?",
            (int(user_id),),
        ).fetchone()
        cur_uname = str(username or (row["username"] if row else "") or "")[:64]
        if row is None:
            con.execute(
                """
                INSERT INTO user_roles(user_id, role, role_version, banned, username, updated_at, updated_by, note)
                VALUES(?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (int(user_id), role, int(banned), cur_uname, float(ts), int(actor_user_id), str(note or "")[:180]),
            )
            return 1
        next_role = str(row["role"]) if preserve_existing_role else role
        next_ver = int(row["role_version"] or 1) + 1
        con.execute(
            """
            UPDATE user_roles
            SET role = ?, role_version = ?, banned = ?, username = ?, updated_at = ?, updated_by = ?, note = ?
            WHERE user_id = ?
            """,
            (next_role, next_ver, int(banned), cur_uname, float(ts), int(actor_user_id), str(note or "")[:180], int(user_id)),
        )
        return next_ver

    def _insert_role_grant_in_tx(
        self,
        con: sqlite3.Connection,
        *,
        user_id: int,
        role: str,
        grant_type: str,
        granted_by: int,
        ts: float,
        expires_at: float | None,
        session_jti: str = "",
        scopes: list[str] | tuple[str, ...] = (),
    ) -> str:
        gid = "grt_" + secrets.token_urlsafe(16)
        con.execute(
            """
            INSERT INTO role_grants(
                grant_id, user_id, role, grant_type, scope_json, session_jti,
                granted_by, granted_at, expires_at, revoked_at, revoked_by, revoke_reason, expiry_notified_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, '', NULL)
            """,
            (
                gid,
                int(user_id),
                str(role),
                str(grant_type),
                json.dumps(list(scopes), ensure_ascii=False),
                str(session_jti or ""),
                int(granted_by),
                float(ts),
                float(expires_at) if expires_at is not None else None,
            ),
        )
        return gid

    def record_unauthorized_actor_event(
        self,
        actor_user_id: int,
        event_type: str,
        *,
        target_user_id: int = 0,
        request_id: str = "",
        detail: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> None:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> None:
            self._append_role_audit(
                con, ts, int(actor_user_id), int(target_user_id), event_type,
                request_id=request_id, detail=detail,
            )

        self._with_conn(True, _op)

    def revoke_session_grant(self, jti: str, *, reason: str = "logout", now: float | None = None) -> int:
        ts = float(time.time() if now is None else now)
        if not jti:
            return 0

        def _op(con: sqlite3.Connection) -> int:
            cur = con.execute(
                """
                UPDATE role_grants
                SET revoked_at = ?, revoke_reason = ?
                WHERE session_jti = ? AND revoked_at IS NULL
                """,
                (ts, str(reason)[:120], str(jti)),
            )
            return int(cur.rowcount or 0)

        return int(self._with_conn(True, _op))

    def get_effective_authorization(
        self,
        user_id: int,
        *,
        owner_id: int | None,
        session_jti: str = "",
        channel: str = "miniapp",
        legacy_scopes: frozenset[str] = frozenset(),
        now: float | None = None,
    ) -> dict[str, Any]:
        """Role/scopes plus v1.2.1 effective capabilities (fail closed)."""
        res = self._get_effective_authorization_base(
            user_id, owner_id=owner_id, session_jti=session_jti, channel=channel,
            legacy_scopes=legacy_scopes, now=now,
        )
        try:
            self.ensure_initialized()
            caps = vedax_capabilities.effective(
                self.db_path, int(user_id), res.get("role"), now=now,
                blocked=bool(res.get("blocked")),
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            caps = {"capabilities": frozenset(), "version": 0, "fingerprint": "0.0",
                    "expires_at": None}
            res["blocked"] = True
        res["capabilities"] = frozenset() if res.get("blocked") else caps["capabilities"]
        res["capabilities_version"] = caps["version"]
        res["capabilities_fingerprint"] = caps["fingerprint"]
        res["capabilities_expires_at"] = caps["expires_at"]
        return res

    def _get_effective_authorization_base(
        self,
        user_id: int,
        *,
        owner_id: int | None,
        session_jti: str = "",
        channel: str = "miniapp",
        legacy_scopes: frozenset[str] = frozenset(),
        now: float | None = None,
    ) -> dict[str, Any]:
        """Compute live server-side effective role and scopes at `now`.

        Strictly enforces temporary & single-session expiry, immediate demotion/banning,
        and fail-closed defaults on every protected request.
        """
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(user_id):
            return {
                "user_id": 0, "role": ROLE_DENIED, "scopes": frozenset(),
                "readonly": True, "can_manage_users": False, "blocked": True,
                "grant_id": "", "grant_type": "", "expires_at": None, "remaining_sec": None,
                "role_version": 0, "username": "",
            }
        uid = int(user_id)
        if owner_id is not None and self._is_valid_uid(owner_id) and uid == int(owner_id):
            return {
                "user_id": uid,
                "role": ROLE_OWNER,
                "scopes": frozenset({SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS, SCOPE_OWNER_MANAGE}),
                "readonly": False,
                "can_manage_users": True,
                "blocked": False,
                "grant_id": "",
                "grant_type": "owner",
                "expires_at": None,
                "remaining_sec": None,
                "role_version": 0,
                "username": "",
            }

        def _op(con: sqlite3.Connection) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
            urow = con.execute("SELECT * FROM user_roles WHERE user_id = ?", (uid,)).fetchone()
            grows = con.execute(
                """
                SELECT * FROM role_grants
                WHERE user_id = ? AND revoked_at IS NULL
                ORDER BY granted_at DESC, grant_id ASC
                """,
                (uid,),
            ).fetchall()
            return (dict(urow) if urow else None, [dict(r) for r in grows])

        urow, grows = self._with_conn(False, _op)
        rv = int(urow["role_version"]) if urow else 0
        db_role = str(urow["role"]) if urow else ""
        uname = str(urow.get("username") or "") if urow else ""

        if urow and (int(urow.get("banned") or 0) == 1 or db_role in (ROLE_BANNED, ROLE_REVOKED, ROLE_DENIED)):
            return {
                "user_id": uid, "role": db_role or ROLE_BANNED, "scopes": frozenset(),
                "readonly": True, "can_manage_users": False, "blocked": True,
                "grant_id": "", "grant_type": "", "expires_at": None, "remaining_sec": None,
                "role_version": rv, "username": uname,
            }

        best_admin: tuple[int, float, dict[str, Any]] | None = None
        active_ro_session: dict[str, Any] | None = None
        active_ro_persistent: dict[str, Any] | None = None
        had_expired_temp_admin = False

        for g in grows:
            g_role = str(g["role"])
            g_type = str(g["grant_type"])
            g_exp = g["expires_at"]
            exp_f = float(g_exp) if g_exp is not None else None
            g_jti = str(g.get("session_jti") or "")

            if g_role == ROLE_ADMIN:
                if g_type == "permanent":
                    cand = (3, float("inf"), g)
                    if best_admin is None or cand[:2] > best_admin[:2]:
                        best_admin = cand
                elif g_type == "temporary":
                    if exp_f is not None and exp_f > ts:
                        cand = (2, exp_f, g)
                        if best_admin is None or cand[:2] > best_admin[:2]:
                            best_admin = cand
                    else:
                        had_expired_temp_admin = True
                elif g_type == "session_only":
                    if session_jti and g_jti == str(session_jti) and exp_f is not None and exp_f > ts:
                        cand = (1, exp_f, g)
                        if best_admin is None or cand[:2] > best_admin[:2]:
                            best_admin = cand
            elif g_role == ROLE_VIEWER:
                if g_type == "readonly_persistent":
                    if active_ro_persistent is None:
                        active_ro_persistent = g
                elif g_type == "readonly_session":
                    if session_jti and g_jti == str(session_jti) and exp_f is not None and exp_f > ts:
                        if active_ro_session is None or float(active_ro_session.get("expires_at") or 0) < exp_f:
                            active_ro_session = g

        if best_admin is not None:
            g = best_admin[2]
            exp_val = float(g["expires_at"]) if g["expires_at"] is not None else None
            rem_sec = max(0, int(exp_val - ts)) if exp_val is not None else None
            return {
                "user_id": uid,
                "role": ROLE_ADMIN,
                "scopes": frozenset({SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS}),
                "readonly": False,
                "can_manage_users": False,
                "blocked": False,
                "grant_id": str(g["grant_id"]),
                "grant_type": str(g["grant_type"]),
                "expires_at": exp_val,
                "remaining_sec": rem_sec,
                "role_version": rv,
                "username": uname,
            }

        if active_ro_session is not None and db_role not in (ROLE_VIEWER,):
            exp_val = float(active_ro_session["expires_at"])
            return {
                "user_id": uid,
                "role": ROLE_VIEWER,
                "scopes": frozenset({SCOPE_DASHBOARD_READ}),
                "readonly": True,
                "can_manage_users": False,
                "blocked": False,
                "grant_id": str(active_ro_session["grant_id"]),
                "grant_type": "readonly_session",
                "expires_at": exp_val,
                "remaining_sec": max(0, int(exp_val - ts)),
                "role_version": rv,
                "username": uname,
            }

        # Persistent VIEWER or auto-reverted expired temporary ADMIN
        if active_ro_persistent is not None or db_role == ROLE_VIEWER or had_expired_temp_admin or (db_role == ROLE_ADMIN and not grows):
            gtype = "expired_to_viewer" if had_expired_temp_admin else "readonly_persistent"
            gid = str(active_ro_persistent["grant_id"]) if active_ro_persistent else ""
            return {
                "user_id": uid,
                "role": ROLE_VIEWER,
                "scopes": frozenset({SCOPE_DASHBOARD_READ}),
                "readonly": True,
                "can_manage_users": False,
                "blocked": False,
                "grant_id": gid,
                "grant_type": gtype,
                "expires_at": None,
                "remaining_sec": None,
                "role_version": rv,
                "username": uname,
            }

        if db_role == ROLE_PENDING:
            return {
                "user_id": uid, "role": ROLE_PENDING, "scopes": frozenset(),
                "readonly": True, "can_manage_users": False, "blocked": False,
                "grant_id": "", "grant_type": "", "expires_at": None, "remaining_sec": None,
                "role_version": rv, "username": uname,
            }

        # Fallback for legacy allowlist configs ONLY when no explicit RBAC decision exists.
        # SECURITY: If OWNER is configured (`owner_id is not None`), non-OWNER legacy entries NEVER auto-receive dashboard.ops!
        if legacy_scopes:
            if owner_id is None and channel == "qr" and SCOPE_DASHBOARD_OPS in legacy_scopes:
                return {
                    "user_id": uid, "role": ROLE_ADMIN,
                    "scopes": frozenset({SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS}),
                    "readonly": False, "can_manage_users": False, "blocked": False,
                    "grant_id": "", "grant_type": "legacy_qr", "expires_at": None, "remaining_sec": None,
                    "role_version": rv, "username": uname,
                }
            if SCOPE_DASHBOARD_READ in legacy_scopes:
                return {
                    "user_id": uid, "role": ROLE_VIEWER,
                    "scopes": frozenset({SCOPE_DASHBOARD_READ}),
                    "readonly": True, "can_manage_users": False, "blocked": False,
                    "grant_id": "", "grant_type": "legacy_allowlist", "expires_at": None, "remaining_sec": None,
                    "role_version": rv, "username": uname,
                }

        return {
            "user_id": uid, "role": ROLE_PENDING, "scopes": frozenset(),
            "readonly": True, "can_manage_users": False, "blocked": False,
            "grant_id": "", "grant_type": "", "expires_at": None, "remaining_sec": None,
            "role_version": rv, "username": uname,
        }

    def create_approval_request(
        self,
        applicant_user_id: int,
        *,
        applicant_username: str = "",
        login_challenge_id: str,
        request_type: str = "desktop_qr_login",
        ttl_seconds: float = DEFAULT_APPROVAL_TTL,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(applicant_user_id):
            return {"ok": False, "code": "invalid_applicant"}
        uid = int(applicant_user_id)
        cid = str(login_challenge_id or "").strip()
        if not cid or len(cid) > 128:
            return {"ok": False, "code": "invalid_challenge"}
        uname = str(applicant_username or "")[:64]
        exp = ts + max(30.0, float(ttl_seconds))

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            urow = con.execute("SELECT role, banned FROM user_roles WHERE user_id = ?", (uid,)).fetchone()
            if urow and (int(urow["banned"] or 0) == 1 or str(urow["role"]) == ROLE_BANNED):
                self._append_role_audit(con, ts, uid, uid, "banned_login_attempt", detail={"request_type": request_type})
                return {"ok": False, "code": "user_banned"}

            ex = con.execute("SELECT * FROM approval_requests WHERE login_challenge_id = ?", (cid,)).fetchone()
            if ex is not None:
                ex_uid = int(ex["applicant_user_id"])
                if ex_uid != uid:
                    self._append_role_audit(
                        con, ts, uid, ex_uid, "challenge_cross_bind_attempt",
                        request_id=str(ex["request_id"]),
                    )
                    return {"ok": False, "code": "challenge_bound_to_other_user"}
                ex_st = str(ex["status"])
                if ex_st in ("PENDING", "AWAITING_PERM_CONFIRM") and float(ex["expires_at"]) > ts:
                    req_d = dict(ex)
                    req_d["ok"] = True
                    req_d["already_exists"] = True
                    req_d["current_role"] = str(urow["role"]) if urow else "UNAPPROVED"
                    return req_d
                return {"ok": False, "code": "challenge_already_finalized", "status": ex_st}

            req_id = "apr_" + secrets.token_urlsafe(24)
            cb_key = secrets.token_urlsafe(12)
            cb_nonce = secrets.token_hex(6)
            con.execute(
                """
                INSERT INTO approval_requests(
                    request_id, callback_key, callback_nonce, applicant_user_id, applicant_username,
                    request_type, login_challenge_id, requested_at, expires_at, status,
                    decision, decided_at, decided_by, grant_id, tg_chat_id, tg_message_id,
                    perm_confirm_nonce, perm_confirm_expires_at, consumed_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', '', NULL, NULL, '', NULL, NULL, '', NULL, NULL)
                """,
                (req_id, cb_key, cb_nonce, uid, uname, str(request_type)[:32], cid, ts, exp),
            )
            if urow is None:
                self._bump_user_role_in_tx(
                    con, uid, ROLE_PENDING, ts=ts, actor_user_id=uid, username=uname, note="approval_requested"
                )
            elif uname and not str(urow["role"] or "").startswith("BAN"):
                con.execute("UPDATE user_roles SET username = ? WHERE user_id = ?", (uname, uid))
            self._append_role_audit(
                con, ts, uid, uid, "approval_requested", request_id=req_id,
                detail={"request_type": request_type, "expires_at": int(exp)},
            )
            row = con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (req_id,)).fetchone()
            out = dict(row)
            out["ok"] = True
            out["already_exists"] = False
            out["current_role"] = str(urow["role"]) if urow else "UNAPPROVED"
            return out

        return self._with_conn(True, _op)

    def self_decide_login_challenge(
        self,
        login_challenge_id: str,
        user_id: int,
        *,
        approve: bool,
        ttl_seconds: float = DEFAULT_APPROVAL_TTL,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Approve/deny a desktop login challenge from an already-authenticated Android session.

        This is a trusted-device path: the caller must already hold a live, unblocked VedaX
        session; it never grants a new role or an elevated capability. Single-winner atomic
        update; no OWNER impersonation and no PocketBase credential involved.
        """
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(user_id):
            return {"ok": False, "code": "invalid_user"}
        uid = int(user_id)
        cid = str(login_challenge_id or "").strip()
        if not cid or len(cid) > 128:
            return {"ok": False, "code": "invalid_challenge"}
        exp = ts + max(30.0, float(ttl_seconds))

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            urow = con.execute("SELECT role, banned FROM user_roles WHERE user_id = ?", (uid,)).fetchone()
            if urow and (int(urow["banned"] or 0) == 1 or str(urow["role"]) in (ROLE_BANNED, ROLE_REVOKED, ROLE_DENIED)):
                self._append_role_audit(con, ts, uid, uid, "self_approve_blocked_user",
                                        detail={"challenge": cid[:12]})
                return {"ok": False, "code": "user_blocked"}

            row = con.execute("SELECT * FROM approval_requests WHERE login_challenge_id = ?", (cid,)).fetchone()
            if row is not None:
                if int(row["applicant_user_id"]) != uid:
                    self._append_role_audit(con, ts, uid, int(row["applicant_user_id"]),
                                            "self_approve_cross_bind_attempt", request_id=str(row["request_id"]))
                    return {"ok": False, "code": "challenge_bound_to_other_user"}
                st = str(row["status"])
                if st in ("APPROVED", "DENIED", "EXPIRED", "CANCELLED", "SEND_FAILED"):
                    return {"ok": False, "code": "already_decided", "status": st}
                if float(row["expires_at"]) <= ts:
                    con.execute(
                        "UPDATE approval_requests SET status = 'EXPIRED', decision = 'expired', decided_at = ? "
                        "WHERE request_id = ? AND status IN ('PENDING', 'AWAITING_PERM_CONFIRM')",
                        (ts, str(row["request_id"])),
                    )
                    return {"ok": False, "code": "expired"}
                req_id = str(row["request_id"])
                expected = st
            else:
                req_id = "apr_" + secrets.token_urlsafe(24)
                cb_key = secrets.token_urlsafe(12)
                cb_nonce = secrets.token_hex(6)
                con.execute(
                    """
                    INSERT INTO approval_requests(
                        request_id, callback_key, callback_nonce, applicant_user_id, applicant_username,
                        request_type, login_challenge_id, requested_at, expires_at, status,
                        decision, decided_at, decided_by, grant_id, tg_chat_id, tg_message_id,
                        perm_confirm_nonce, perm_confirm_expires_at, consumed_at
                    ) VALUES(?, ?, ?, ?, ?, 'desktop_qr_login_android', ?, ?, ?, 'PENDING',
                             '', NULL, NULL, '', NULL, NULL, '', NULL, NULL)
                    """,
                    (req_id, cb_key, cb_nonce, uid, "", cid, ts, exp),
                )
                expected = "PENDING"

            decision = "android_self_approved" if approve else "android_self_denied"
            new_status = "APPROVED" if approve else "DENIED"
            cur = con.execute(
                """
                UPDATE approval_requests
                SET status = ?, decision = ?, decided_at = ?, decided_by = ?,
                    callback_nonce = ?, perm_confirm_nonce = ''
                WHERE request_id = ? AND status = ?
                """,
                (new_status, decision, ts, uid, secrets.token_hex(6), req_id, expected),
            )
            if cur.rowcount != 1:
                return {"ok": False, "code": "concurrent_conflict"}
            self._append_role_audit(
                con, ts, uid, uid, "desktop_login_self_decided",
                request_id=req_id, detail={"decision": decision, "channel": "android_session"},
            )
            fin = con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (req_id,)).fetchone()
            out = dict(fin)
            out["ok"] = True
            return out

        return self._with_conn(True, _op)

    def attach_approval_message(self, request_id: str, *, chat_id: int, message_id: int) -> bool:
        def _op(con: sqlite3.Connection) -> bool:
            cur = con.execute(
                "UPDATE approval_requests SET tg_chat_id = ?, tg_message_id = ? WHERE request_id = ?",
                (int(chat_id), int(message_id), str(request_id)),
            )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def mark_approval_send_failed(self, request_id: str, *, reason: str = "", now: float | None = None) -> bool:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> bool:
            row = con.execute(
                "SELECT applicant_user_id, status FROM approval_requests WHERE request_id = ?",
                (str(request_id),),
            ).fetchone()
            if row is None or str(row["status"]) != "PENDING":
                return False
            new_nonce = secrets.token_hex(6)
            cur = con.execute(
                """
                UPDATE approval_requests
                SET status = 'SEND_FAILED', decision = 'send_failed', decided_at = ?, callback_nonce = ?
                WHERE request_id = ? AND status = 'PENDING'
                """,
                (ts, new_nonce, str(request_id)),
            )
            if cur.rowcount == 1:
                self._append_role_audit(
                    con, ts, 0, int(row["applicant_user_id"]), "approval_send_failed",
                    request_id=str(request_id), detail={"reason": str(reason)[:120]},
                )
                return True
            return False

        return bool(self._with_conn(True, _op))

    def get_approval_request(
        self,
        request_id: str | None = None,
        *,
        callback_key: str | None = None,
        login_challenge_id: str | None = None,
    ) -> dict[str, Any] | None:
        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            if request_id:
                row = con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (str(request_id),)).fetchone()
            elif callback_key:
                row = con.execute("SELECT * FROM approval_requests WHERE callback_key = ?", (str(callback_key),)).fetchone()
            elif login_challenge_id:
                row = con.execute("SELECT * FROM approval_requests WHERE login_challenge_id = ?", (str(login_challenge_id),)).fetchone()
            else:
                return None
            return dict(row) if row else None

        return self._with_conn(False, _op)

    def get_grant(self, grant_id: str) -> dict[str, Any] | None:
        if not grant_id:
            return None

        def _op(con: sqlite3.Connection) -> dict[str, Any] | None:
            row = con.execute("SELECT * FROM role_grants WHERE grant_id = ?", (str(grant_id),)).fetchone()
            return dict(row) if row else None

        return self._with_conn(False, _op)

    def _resolve_approval_row(
        self,
        con: sqlite3.Connection,
        *,
        request_id: str | None,
        callback_key: str | None,
    ) -> sqlite3.Row | None:
        if request_id:
            return con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (str(request_id),)).fetchone()
        if callback_key:
            return con.execute("SELECT * FROM approval_requests WHERE callback_key = ?", (str(callback_key),)).fetchone()
        return None

    def initiate_permanent_admin_confirm(
        self,
        *,
        request_id: str | None = None,
        callback_key: str | None = None,
        actor_user_id: int,
        owner_id: int | None,
        callback_nonce: str,
        confirm_ttl_sec: float = DEFAULT_PERM_CONFIRM_TTL,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_perm_confirm_init",
                request_id=str(request_id or ""), now=ts,
            )
            return {"ok": False, "code": "owner_required"}

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            row = self._resolve_approval_row(con, request_id=request_id, callback_key=callback_key)
            if row is None:
                return {"ok": False, "code": "not_found"}
            st = str(row["status"])
            if st in ("APPROVED", "DENIED", "EXPIRED", "CANCELLED", "SEND_FAILED"):
                return {"ok": False, "code": "already_decided", "status": st, "decision": str(row["decision"])}
            if float(row["expires_at"]) <= ts:
                con.execute(
                    "UPDATE approval_requests SET status = 'EXPIRED', callback_nonce = ? WHERE request_id = ? AND status IN ('PENDING', 'AWAITING_PERM_CONFIRM')",
                    (secrets.token_hex(6), str(row["request_id"])),
                )
                return {"ok": False, "code": "expired", "status": "EXPIRED"}
            if st != "PENDING":
                return {"ok": False, "code": "already_awaiting_confirm", "status": st}
            if not callback_nonce or not hmac.compare_digest(str(row["callback_nonce"]), str(callback_nonce)):
                return {"ok": False, "code": "stale_callback"}

            new_cb_nonce = secrets.token_hex(6)
            perm_nonce = secrets.token_hex(8)
            perm_exp = min(float(row["expires_at"]), ts + max(30.0, float(confirm_ttl_sec)))

            cur = con.execute(
                """
                UPDATE approval_requests
                SET status = 'AWAITING_PERM_CONFIRM',
                    callback_nonce = ?,
                    perm_confirm_nonce = ?,
                    perm_confirm_expires_at = ?
                WHERE request_id = ? AND status = 'PENDING' AND callback_nonce = ?
                """,
                (new_cb_nonce, perm_nonce, perm_exp, str(row["request_id"]), str(row["callback_nonce"])),
            )
            if cur.rowcount != 1:
                return {"ok": False, "code": "concurrent_conflict"}
            self._append_role_audit(
                con, ts, int(owner_id), int(row["applicant_user_id"]), "permanent_confirm_prompted",
                request_id=str(row["request_id"]),
            )
            upd = con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (str(row["request_id"]),)).fetchone()
            out = dict(upd)
            out["ok"] = True
            return out

        return self._with_conn(True, _op)

    def create_owner_perm_grant_intent(
        self,
        actor_user_id: int,
        owner_id: int | None,
        target_user_id: int,
        *,
        confirm_ttl_sec: float = DEFAULT_PERM_CONFIRM_TTL,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Create a dedicated AWAITING_PERM_CONFIRM record for direct /users permanent admin grant."""
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_perm_intent",
                target_user_id=int(target_user_id or 0), now=ts,
            )
            return {"ok": False, "code": "owner_required"}
        if not self._is_valid_uid(target_user_id) or int(target_user_id) == int(owner_id):
            return {"ok": False, "code": "invalid_target"}
        tuid = int(target_user_id)
        oid = int(owner_id)
        exp = ts + max(30.0, float(confirm_ttl_sec))

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            urow = con.execute("SELECT role, banned FROM user_roles WHERE user_id = ?", (tuid,)).fetchone()
            if urow and (int(urow["banned"] or 0) == 1 or str(urow["role"]) == ROLE_BANNED):
                return {"ok": False, "code": "target_user_banned"}
            req_id = "apr_" + secrets.token_urlsafe(24)
            cb_key = secrets.token_urlsafe(12)
            cb_nonce = secrets.token_hex(6)
            perm_nonce = secrets.token_hex(8)
            cid = "direct_perm_" + secrets.token_urlsafe(18)
            con.execute(
                """
                INSERT INTO approval_requests(
                    request_id, callback_key, callback_nonce, applicant_user_id, applicant_username,
                    request_type, login_challenge_id, requested_at, expires_at, status,
                    decision, decided_at, decided_by, grant_id, tg_chat_id, tg_message_id,
                    perm_confirm_nonce, perm_confirm_expires_at, consumed_at
                ) VALUES(?, ?, ?, ?, '', 'owner_direct_perm_grant', ?, ?, ?, 'AWAITING_PERM_CONFIRM',
                         '', NULL, NULL, '', NULL, NULL, ?, ?, NULL)
                """,
                (req_id, cb_key, cb_nonce, tuid, cid, ts, exp, perm_nonce, exp),
            )
            self._append_role_audit(
                con, ts, oid, tuid, "permanent_confirm_prompted",
                request_id=req_id, detail={"source": "owner_direct"},
            )
            row = con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (req_id,)).fetchone()
            out = dict(row)
            out["ok"] = True
            return out

        return self._with_conn(True, _op)

    def decide_approval_request(
        self,
        *,
        request_id: str | None = None,
        callback_key: str | None = None,
        actor_user_id: int,
        owner_id: int | None,
        decision: str,
        callback_nonce: str = "",
        perm_confirm_nonce: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Atomically approve/deny/cancel a pending approval request (single-winner, OWNER-only)."""
        ts = float(time.time() if now is None else now)
        valid_decisions = {
            "readonly_session",
            "readonly_persistent",
            "admin_1h",
            "admin_24h",
            "admin_session",
            "permanent_admin_confirm",
            "permanent_admin_cancel",
            "deny",
        }
        dec = str(decision or "").strip()
        if dec not in valid_decisions:
            return {"ok": False, "code": "invalid_decision"}
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_approval_attempt",
                request_id=str(request_id or ""), detail={"decision": dec}, now=ts,
            )
            return {"ok": False, "code": "owner_required"}
        oid = int(owner_id)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            row = self._resolve_approval_row(con, request_id=request_id, callback_key=callback_key)
            if row is None:
                return {"ok": False, "code": "not_found"}
            req_id = str(row["request_id"])
            st = str(row["status"])
            app_uid = int(row["applicant_user_id"])

            if st in ("APPROVED", "DENIED", "EXPIRED", "CANCELLED", "SEND_FAILED"):
                return {
                    "ok": False,
                    "code": "already_decided",
                    "status": st,
                    "decision": str(row["decision"]),
                    "grant_id": str(row["grant_id"] or ""),
                    "request_id": req_id,
                    "applicant_user_id": app_uid,
                }

            if float(row["expires_at"]) <= ts:
                con.execute(
                    """
                    UPDATE approval_requests
                    SET status = 'EXPIRED', decision = 'expired', decided_at = ?, callback_nonce = ?, perm_confirm_nonce = ''
                    WHERE request_id = ? AND status IN ('PENDING', 'AWAITING_PERM_CONFIRM')
                    """,
                    (ts, secrets.token_hex(6), req_id),
                )
                self._append_role_audit(con, ts, oid, app_uid, "approval_expired", request_id=req_id)
                return {"ok": False, "code": "expired", "status": "EXPIRED", "request_id": req_id}

            if dec in ("permanent_admin_confirm", "permanent_admin_cancel"):
                if st != "AWAITING_PERM_CONFIRM":
                    return {"ok": False, "code": "not_awaiting_perm_confirm", "status": st}
                if not perm_confirm_nonce or not hmac.compare_digest(str(row["perm_confirm_nonce"]), str(perm_confirm_nonce)):
                    return {"ok": False, "code": "stale_callback"}
                pexp = float(row["perm_confirm_expires_at"] or 0)
                if dec == "permanent_admin_confirm" and pexp <= ts:
                    con.execute(
                        "UPDATE approval_requests SET status = 'EXPIRED', decision = 'expired', decided_at = ?, perm_confirm_nonce = '', callback_nonce = ? WHERE request_id = ?",
                        (ts, secrets.token_hex(6), req_id),
                    )
                    return {"ok": False, "code": "expired", "status": "EXPIRED"}
                expected_status = "AWAITING_PERM_CONFIRM"
                nonce_clause_ok = True
            else:
                if st != "PENDING":
                    return {"ok": False, "code": "already_decided", "status": st, "decision": str(row["decision"])}
                if not callback_nonce or not hmac.compare_digest(str(row["callback_nonce"]), str(callback_nonce)):
                    return {"ok": False, "code": "stale_callback"}
                expected_status = "PENDING"
                nonce_clause_ok = True

            if not nonce_clause_ok:
                return {"ok": False, "code": "stale_callback"}

            if dec != "deny" and dec != "permanent_admin_cancel":
                if app_uid == oid:
                    return {"ok": False, "code": "cannot_approve_owner_as_applicant"}
                urow = con.execute("SELECT role, banned FROM user_roles WHERE user_id = ?", (app_uid,)).fetchone()
                if urow and (int(urow["banned"] or 0) == 1 or str(urow["role"]) == ROLE_BANNED):
                    return {"ok": False, "code": "applicant_banned"}

            next_cb_nonce = secrets.token_hex(6)
            grant_id = ""
            grant_expires_at: float | None = None
            grant_type = ""
            new_req_status = "APPROVED"

            if dec == "deny":
                new_req_status = "DENIED"
            elif dec == "permanent_admin_cancel":
                new_req_status = "CANCELLED"
            elif dec == "readonly_session":
                grant_type = "readonly_session"
                grant_expires_at = ts + DEFAULT_READONLY_SESSION_TTL
                grant_id = self._insert_role_grant_in_tx(
                    con, user_id=app_uid, role=ROLE_VIEWER, grant_type=grant_type,
                    granted_by=oid, ts=ts, expires_at=grant_expires_at, scopes=[SCOPE_DASHBOARD_READ],
                )
            elif dec == "readonly_persistent":
                con.execute(
                    "UPDATE role_grants SET revoked_at = ?, revoked_by = ?, revoke_reason = 'demoted_to_viewer' "
                    "WHERE user_id = ? AND role = 'ADMIN' AND grant_type IN ('temporary', 'permanent') AND revoked_at IS NULL",
                    (ts, oid, app_uid),
                )
                grant_type = "readonly_persistent"
                grant_expires_at = None
                grant_id = self._insert_role_grant_in_tx(
                    con, user_id=app_uid, role=ROLE_VIEWER, grant_type=grant_type,
                    granted_by=oid, ts=ts, expires_at=None, scopes=[SCOPE_DASHBOARD_READ],
                )
            elif dec == "admin_1h":
                con.execute(
                    "UPDATE role_grants SET revoked_at = ?, revoked_by = ?, revoke_reason = 'superseded' "
                    "WHERE user_id = ? AND role = 'ADMIN' AND grant_type IN ('temporary', 'permanent') AND revoked_at IS NULL",
                    (ts, oid, app_uid),
                )
                grant_type = "temporary"
                grant_expires_at = ts + 3600
                grant_id = self._insert_role_grant_in_tx(
                    con, user_id=app_uid, role=ROLE_ADMIN, grant_type=grant_type,
                    granted_by=oid, ts=ts, expires_at=grant_expires_at, scopes=[SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS],
                )
            elif dec == "admin_24h":
                con.execute(
                    "UPDATE role_grants SET revoked_at = ?, revoked_by = ?, revoke_reason = 'superseded' "
                    "WHERE user_id = ? AND role = 'ADMIN' AND grant_type IN ('temporary', 'permanent') AND revoked_at IS NULL",
                    (ts, oid, app_uid),
                )
                grant_type = "temporary"
                grant_expires_at = ts + 86400
                grant_id = self._insert_role_grant_in_tx(
                    con, user_id=app_uid, role=ROLE_ADMIN, grant_type=grant_type,
                    granted_by=oid, ts=ts, expires_at=grant_expires_at, scopes=[SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS],
                )
            elif dec == "admin_session":
                grant_type = "session_only"
                grant_expires_at = ts + DEFAULT_SESSION_ADMIN_TTL
                grant_id = self._insert_role_grant_in_tx(
                    con, user_id=app_uid, role=ROLE_ADMIN, grant_type=grant_type,
                    granted_by=oid, ts=ts, expires_at=grant_expires_at, scopes=[SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS],
                )
            elif dec == "permanent_admin_confirm":
                con.execute(
                    "UPDATE role_grants SET revoked_at = ?, revoked_by = ?, revoke_reason = 'superseded' "
                    "WHERE user_id = ? AND role = 'ADMIN' AND grant_type IN ('temporary', 'permanent') AND revoked_at IS NULL",
                    (ts, oid, app_uid),
                )
                grant_type = "permanent"
                grant_expires_at = None
                grant_id = self._insert_role_grant_in_tx(
                    con, user_id=app_uid, role=ROLE_ADMIN, grant_type=grant_type,
                    granted_by=oid, ts=ts, expires_at=None, scopes=[SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS],
                )

            cur = con.execute(
                """
                UPDATE approval_requests
                SET status = ?, decision = ?, decided_at = ?, decided_by = ?,
                    grant_id = ?, callback_nonce = ?, perm_confirm_nonce = ''
                WHERE request_id = ? AND status = ?
                """,
                (new_req_status, dec, ts, oid, grant_id, next_cb_nonce, req_id, expected_status),
            )
            if cur.rowcount != 1:
                raise StateStoreError("approval concurrency invariant violated")

            uname = str(row["applicant_username"] or "")
            if dec == "deny":
                urow = con.execute("SELECT role FROM user_roles WHERE user_id = ?", (app_uid,)).fetchone()
                if urow is None or str(urow["role"]) == ROLE_PENDING:
                    self._bump_user_role_in_tx(
                        con, app_uid, ROLE_DENIED, ts=ts, actor_user_id=oid, username=uname, note="approval_denied"
                    )
            elif dec == "permanent_admin_cancel":
                self._bump_user_role_in_tx(
                    con, app_uid, ROLE_PENDING, ts=ts, actor_user_id=oid, username=uname,
                    note="perm_admin_cancelled", preserve_existing_role=True,
                )
            elif dec in ("readonly_session", "admin_session"):
                # Single-session login NEVER changes account's long-term role!
                self._bump_user_role_in_tx(
                    con, app_uid, ROLE_PENDING, ts=ts, actor_user_id=oid, username=uname,
                    note=f"grant_{dec}", preserve_existing_role=True,
                )
            elif dec == "readonly_persistent":
                self._bump_user_role_in_tx(
                    con, app_uid, ROLE_VIEWER, ts=ts, actor_user_id=oid, username=uname, note="readonly_persistent"
                )
            elif dec in ("admin_1h", "admin_24h", "permanent_admin_confirm"):
                self._bump_user_role_in_tx(
                    con, app_uid, ROLE_ADMIN, ts=ts, actor_user_id=oid, username=uname, note=f"grant_{dec}"
                )

            self._append_role_audit(
                con, ts, oid, app_uid, f"approval_{new_req_status.lower()}",
                grant_id=grant_id, request_id=req_id,
                detail={"decision": dec, "grant_type": grant_type, "expires_at": grant_expires_at},
            )
            fin = con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (req_id,)).fetchone()
            out = dict(fin)
            out["ok"] = True
            out["grant_type"] = grant_type
            out["grant_expires_at"] = grant_expires_at
            return out

        return self._with_conn(True, _op)

    def consume_approved_challenge(
        self,
        request_id: str,
        *,
        login_challenge_id: str,
        applicant_user_id: int,
        session_jti: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            row = con.execute("SELECT * FROM approval_requests WHERE request_id = ?", (str(request_id),)).fetchone()
            if row is None:
                return {"ok": False, "code": "not_found"}
            if str(row["login_challenge_id"]) != str(login_challenge_id) or int(row["applicant_user_id"]) != int(applicant_user_id):
                return {"ok": False, "code": "challenge_mismatch"}
            if str(row["status"]) != "APPROVED":
                return {"ok": False, "code": "not_approved", "status": str(row["status"])}
            if row["consumed_at"] is not None:
                return {"ok": False, "code": "already_consumed"}

            urow = con.execute("SELECT role, banned FROM user_roles WHERE user_id = ?", (int(applicant_user_id),)).fetchone()
            if urow and (int(urow["banned"] or 0) == 1 or str(urow["role"]) in (ROLE_BANNED, ROLE_REVOKED, ROLE_DENIED)):
                return {"ok": False, "code": "user_blocked"}

            gid = str(row["grant_id"] or "")
            grant = None
            if gid:
                grow = con.execute("SELECT * FROM role_grants WHERE grant_id = ?", (gid,)).fetchone()
                if grow is None or grow["revoked_at"] is not None:
                    return {"ok": False, "code": "grant_revoked"}
                if grow["expires_at"] is not None and float(grow["expires_at"]) <= ts:
                    return {"ok": False, "code": "grant_expired"}
                grant = dict(grow)

            cur = con.execute(
                "UPDATE approval_requests SET consumed_at = ? WHERE request_id = ? AND consumed_at IS NULL",
                (ts, str(request_id)),
            )
            if cur.rowcount != 1:
                return {"ok": False, "code": "already_consumed"}

            if grant and str(grant["grant_type"]) in ("session_only", "readonly_session"):
                if not session_jti:
                    raise StateStoreError("session_jti required for single-session grant")
                con.execute(
                    "UPDATE role_grants SET session_jti = ? WHERE grant_id = ? AND session_jti = ''",
                    (str(session_jti), gid),
                )

            return {
                "ok": True,
                "request_id": str(request_id),
                "grant_id": gid,
                "grant_type": str(grant["grant_type"]) if grant else "",
                "expires_at": float(grant["expires_at"]) if (grant and grant["expires_at"] is not None) else None,
            }

        return self._with_conn(True, _op)

    def owner_grant_role(
        self,
        actor_user_id: int,
        owner_id: int | None,
        target_user_id: int,
        *,
        grant_mode: str,
        username: str = "",
        note: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_owner_grant",
                target_user_id=int(target_user_id or 0), detail={"grant_mode": grant_mode}, now=ts,
            )
            return {"ok": False, "code": "owner_required"}
        oid = int(owner_id)
        if not self._is_valid_uid(target_user_id) or int(target_user_id) == oid:
            return {"ok": False, "code": "cannot_modify_owner"}
        tuid = int(target_user_id)
        mode_map = {
            "admin_1h": (ROLE_ADMIN, "temporary", ts + 3600, [SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS]),
            "admin_24h": (ROLE_ADMIN, "temporary", ts + 86400, [SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS]),
            "permanent_admin": (ROLE_ADMIN, "permanent", None, [SCOPE_DASHBOARD_READ, SCOPE_DASHBOARD_OPS]),
            "viewer": (ROLE_VIEWER, "readonly_persistent", None, [SCOPE_DASHBOARD_READ]),
        }
        if grant_mode not in mode_map:
            return {"ok": False, "code": "invalid_grant_mode"}
        role, gtype, exp, scopes = mode_map[grant_mode]

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            urow = con.execute("SELECT role, banned FROM user_roles WHERE user_id = ?", (tuid,)).fetchone()
            if urow and int(urow["banned"] or 0) == 1:
                return {"ok": False, "code": "target_user_banned"}
            if role == ROLE_VIEWER:
                con.execute(
                    "UPDATE role_grants SET revoked_at = ?, revoked_by = ?, revoke_reason = 'demoted_to_viewer' WHERE user_id = ? AND role = 'ADMIN' AND revoked_at IS NULL",
                    (ts, oid, tuid),
                )
            else:
                con.execute(
                    "UPDATE role_grants SET revoked_at = ?, revoked_by = ?, revoke_reason = 'superseded' WHERE user_id = ? AND role = 'ADMIN' AND grant_type IN ('temporary', 'permanent') AND revoked_at IS NULL",
                    (ts, oid, tuid),
                )
            gid = self._insert_role_grant_in_tx(
                con, user_id=tuid, role=role, grant_type=gtype,
                granted_by=oid, ts=ts, expires_at=exp, scopes=scopes,
            )
            rv = self._bump_user_role_in_tx(
                con, tuid, role, ts=ts, actor_user_id=oid, username=username, note=note or grant_mode
            )
            self._append_role_audit(
                con, ts, oid, tuid, f"owner_grant_{grant_mode}", grant_id=gid,
                detail={"expires_at": exp},
            )
            return {"ok": True, "user_id": tuid, "role": role, "grant_id": gid, "grant_type": gtype, "expires_at": exp, "role_version": rv}

        return self._with_conn(True, _op)

    def owner_renew_admin(
        self,
        actor_user_id: int,
        owner_id: int | None,
        target_user_id: int,
        *,
        duration_key: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        dur_map = {"1h": 3600, "24h": 86400}
        if str(duration_key) not in dur_map:
            return {"ok": False, "code": "invalid_duration"}
        return self.owner_grant_role(
            actor_user_id, owner_id, target_user_id,
            grant_mode=f"admin_{duration_key}", note=f"renew_{duration_key}", now=ts,
        )

    def owner_demote_to_viewer(
        self,
        actor_user_id: int,
        owner_id: int | None,
        target_user_id: int,
        *,
        reason: str = "owner_demote",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_owner_demote",
                target_user_id=int(target_user_id or 0), now=ts,
            )
            return {"ok": False, "code": "owner_required"}
        oid = int(owner_id)
        if not self._is_valid_uid(target_user_id) or int(target_user_id) == oid:
            return {"ok": False, "code": "cannot_modify_owner"}
        tuid = int(target_user_id)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            cur = con.execute(
                """
                UPDATE role_grants
                SET revoked_at = ?, revoked_by = ?, revoke_reason = ?
                WHERE user_id = ? AND role = 'ADMIN' AND revoked_at IS NULL
                """,
                (ts, oid, str(reason)[:120], tuid),
            )
            has_ro = con.execute(
                "SELECT 1 FROM role_grants WHERE user_id = ? AND role = 'VIEWER' AND grant_type = 'readonly_persistent' AND revoked_at IS NULL",
                (tuid,),
            ).fetchone()
            if not has_ro:
                self._insert_role_grant_in_tx(
                    con, user_id=tuid, role=ROLE_VIEWER, grant_type="readonly_persistent",
                    granted_by=oid, ts=ts, expires_at=None, scopes=[SCOPE_DASHBOARD_READ],
                )
            rv = self._bump_user_role_in_tx(con, tuid, ROLE_VIEWER, ts=ts, actor_user_id=oid, note=reason)
            self._append_role_audit(
                con, ts, oid, tuid, "owner_demote_viewer",
                detail={"revoked_admin_grants": int(cur.rowcount or 0), "reason": reason},
            )
            return {"ok": True, "user_id": tuid, "role": ROLE_VIEWER, "revoked_admin_grants": int(cur.rowcount or 0), "role_version": rv}

        return self._with_conn(True, _op)

    def owner_revoke_all_user_sessions(
        self,
        actor_user_id: int,
        owner_id: int | None,
        target_user_id: int,
        *,
        reason: str = "owner_revoke_sessions",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_owner_revoke_sessions",
                target_user_id=int(target_user_id or 0), now=ts,
            )
            return {"ok": False, "code": "owner_required"}
        oid = int(owner_id)
        if not self._is_valid_uid(target_user_id) or int(target_user_id) == oid:
            return {"ok": False, "code": "cannot_modify_owner"}
        tuid = int(target_user_id)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            rev_gen = self._revoke_user_sessions_in_tx(con, tuid, ts, ts, reason)
            cur = con.execute(
                """
                UPDATE role_grants
                SET revoked_at = ?, revoked_by = ?, revoke_reason = ?
                WHERE user_id = ? AND grant_type IN ('session_only', 'readonly_session') AND revoked_at IS NULL
                """,
                (ts, oid, str(reason)[:120], tuid),
            )
            self._append_role_audit(
                con, ts, oid, tuid, "owner_revoke_sessions",
                detail={"revocation_gen": rev_gen, "revoked_session_grants": int(cur.rowcount or 0)},
            )
            return {"ok": True, "user_id": tuid, "revocation_gen": rev_gen, "revoked_session_grants": int(cur.rowcount or 0)}

        return self._with_conn(True, _op)

    def owner_ban_user(
        self,
        actor_user_id: int,
        owner_id: int | None,
        target_user_id: int,
        *,
        reason: str = "owner_ban",
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_owner_ban",
                target_user_id=int(target_user_id or 0), now=ts,
            )
            return {"ok": False, "code": "owner_required"}
        oid = int(owner_id)
        if not self._is_valid_uid(target_user_id) or int(target_user_id) == oid:
            return {"ok": False, "code": "cannot_modify_owner"}
        tuid = int(target_user_id)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            con.execute(
                """
                UPDATE role_grants
                SET revoked_at = ?, revoked_by = ?, revoke_reason = ?
                WHERE user_id = ? AND revoked_at IS NULL
                """,
                (ts, oid, str(reason)[:120], tuid),
            )
            con.execute(
                """
                UPDATE approval_requests
                SET status = 'DENIED', decision = 'user_banned', decided_at = ?, decided_by = ?,
                    callback_nonce = ?, perm_confirm_nonce = ''
                WHERE applicant_user_id = ? AND status IN ('PENDING', 'AWAITING_PERM_CONFIRM')
                """,
                (ts, oid, secrets.token_hex(6), tuid),
            )
            rv = self._bump_user_role_in_tx(con, tuid, ROLE_BANNED, ts=ts, actor_user_id=oid, banned=1, note=reason)
            rev_gen = self._revoke_user_sessions_in_tx(con, tuid, ts, ts, reason)
            self._append_role_audit(con, ts, oid, tuid, "owner_ban_user", detail={"revocation_gen": rev_gen})
            return {"ok": True, "user_id": tuid, "role": ROLE_BANNED, "role_version": rv, "revocation_gen": rev_gen}

        return self._with_conn(True, _op)

    def owner_unban_user(
        self,
        actor_user_id: int,
        owner_id: int | None,
        target_user_id: int,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        if not self._is_valid_uid(owner_id) or not self._is_valid_uid(actor_user_id) or int(actor_user_id) != int(owner_id):
            self.record_unauthorized_actor_event(
                int(actor_user_id or 0), "unauthorized_owner_unban",
                target_user_id=int(target_user_id or 0), now=ts,
            )
            return {"ok": False, "code": "owner_required"}
        oid = int(owner_id)
        if not self._is_valid_uid(target_user_id) or int(target_user_id) == oid:
            return {"ok": False, "code": "cannot_modify_owner"}
        tuid = int(target_user_id)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            rv = self._bump_user_role_in_tx(con, tuid, ROLE_VIEWER, ts=ts, actor_user_id=oid, banned=0, note="owner_unban")
            self._insert_role_grant_in_tx(
                con, user_id=tuid, role=ROLE_VIEWER, grant_type="readonly_persistent",
                granted_by=oid, ts=ts, expires_at=None, scopes=[SCOPE_DASHBOARD_READ],
            )
            self._append_role_audit(con, ts, oid, tuid, "owner_unban_user", detail={"restored_role": ROLE_VIEWER})
            return {"ok": True, "user_id": tuid, "role": ROLE_VIEWER, "role_version": rv}

        return self._with_conn(True, _op)

    def list_users_overview(self, *, owner_id: int | None, now: float | None = None) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            urows = con.execute("SELECT * FROM user_roles ORDER BY updated_at DESC, user_id ASC").fetchall()
            grows = con.execute("SELECT * FROM role_grants WHERE revoked_at IS NULL ORDER BY granted_at DESC").fetchall()
            prows = con.execute(
                """
                SELECT request_id, applicant_user_id, applicant_username, request_type, requested_at, expires_at, status
                FROM approval_requests
                WHERE status IN ('PENDING', 'AWAITING_PERM_CONFIRM') AND expires_at > ?
                ORDER BY requested_at DESC LIMIT 20
                """,
                (ts,),
            ).fetchall()
            arows = con.execute(
                """
                SELECT audit_id, ts, actor_user_id, target_user_id, event_type, grant_id, request_id, detail_json
                FROM role_audit_log
                ORDER BY ts DESC LIMIT 15
                """
            ).fetchall()
            return {
                "users": [dict(r) for r in urows],
                "grants": [dict(r) for r in grows],
                "pending": [dict(r) for r in prows],
                "audit": [dict(r) for r in arows],
            }

        raw = self._with_conn(False, _op)
        grants_by_uid: dict[int, list[dict[str, Any]]] = {}
        for g in raw["grants"]:
            grants_by_uid.setdefault(int(g["user_id"]), []).append(g)

        admins_temp: list[dict[str, Any]] = []
        admins_perm: list[dict[str, Any]] = []
        viewers: list[dict[str, Any]] = []
        banned: list[dict[str, Any]] = []

        for u in raw["users"]:
            uid = int(u["user_id"])
            if owner_id and uid == int(owner_id):
                continue
            uname = str(u.get("username") or "")
            u_grants = grants_by_uid.get(uid, [])
            if int(u.get("banned") or 0) == 1 or u["role"] == ROLE_BANNED:
                banned.append({"user_id": uid, "username": uname, "updated_at": u["updated_at"], "note": u["note"]})
                continue
            perm_g = next((g for g in u_grants if g["role"] == ROLE_ADMIN and g["grant_type"] == "permanent"), None)
            if perm_g is not None:
                admins_perm.append({
                    "user_id": uid, "username": uname, "grant_id": perm_g["grant_id"],
                    "granted_at": perm_g["granted_at"], "grant_type": "permanent",
                })
                continue
            temp_g = next(
                (g for g in u_grants if g["role"] == ROLE_ADMIN and g["grant_type"] == "temporary" and g["expires_at"] is not None and float(g["expires_at"]) > ts),
                None,
            )
            if temp_g is not None:
                rem = max(0, int(float(temp_g["expires_at"]) - ts))
                admins_temp.append({
                    "user_id": uid, "username": uname, "grant_id": temp_g["grant_id"],
                    "expires_at": float(temp_g["expires_at"]), "remaining_sec": rem, "grant_type": "temporary",
                })
                continue
            if u["role"] in (ROLE_VIEWER, ROLE_ADMIN) or any(g["role"] == ROLE_VIEWER for g in u_grants):
                viewers.append({"user_id": uid, "username": uname, "updated_at": u["updated_at"], "role": ROLE_VIEWER})

        return {
            "owner_id": int(owner_id) if owner_id else None,
            "admins_temporary": admins_temp,
            "admins_permanent": admins_perm,
            "viewers": viewers,
            "banned": banned,
            "pending_requests": raw["pending"],
            "recent_audit": raw["audit"],
        }

    def pop_unnotified_expired_grants(self, *, now: float | None = None, limit: int = 20) -> list[dict[str, Any]]:
        """Atomically claim expired temporary ADMIN grants once for single-shot expiry notification."""
        ts = float(time.time() if now is None else now)

        def _op(con: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = con.execute(
                """
                SELECT g.grant_id, g.user_id, g.grant_type, g.granted_at, g.expires_at,
                       COALESCE(u.username, '') AS username, COALESCE(u.banned, 0) AS banned
                FROM role_grants g
                LEFT JOIN user_roles u ON u.user_id = g.user_id
                WHERE g.role = 'ADMIN'
                  AND g.grant_type = 'temporary'
                  AND g.revoked_at IS NULL
                  AND g.expires_at IS NOT NULL
                  AND g.expires_at <= ?
                  AND g.expiry_notified_at IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM role_grants g2
                      WHERE g2.user_id = g.user_id
                        AND g2.role = 'ADMIN'
                        AND g2.grant_type IN ('temporary', 'permanent')
                        AND g2.revoked_at IS NULL
                        AND (g2.expires_at IS NULL OR g2.expires_at > ?)
                  )
                ORDER BY g.expires_at ASC
                LIMIT ?
                """,
                (ts, ts, max(1, int(limit))),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                cur = con.execute(
                    "UPDATE role_grants SET expiry_notified_at = ? WHERE grant_id = ? AND expiry_notified_at IS NULL",
                    (ts, str(r["grant_id"])),
                )
                if cur.rowcount == 1:
                    out.append(dict(r))
            return out

        return self._with_conn(True, _op)

    def issue_action_confirmation(
        self,
        user_id: int,
        session_jti: str,
        action: str,
        params_hash: str,
        *,
        ttl_seconds: float = DEFAULT_ACTION_CONFIRM_TTL,
        max_expires_at: float | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = float(time.time() if now is None else now)
        exp = ts + max(5.0, min(600.0, float(ttl_seconds)))
        if max_expires_at is not None:
            exp = min(exp, float(max_expires_at))
        tok = "cfm_" + secrets.token_urlsafe(24)

        def _op(con: sqlite3.Connection) -> dict[str, Any]:
            con.execute("DELETE FROM action_confirmations WHERE expires_at <= ?", (ts - 60.0,))
            con.execute(
                """
                INSERT INTO action_confirmations(confirm_token, user_id, session_jti, action, params_hash, created_at, expires_at, used_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (tok, int(user_id), str(session_jti or ""), str(action)[:64], str(params_hash)[:128], ts, exp),
            )
            return {"ok": True, "confirm_token": tok, "expires_at": exp}

        return self._with_conn(True, _op)

    def consume_action_confirmation(
        self,
        confirm_token: str,
        *,
        user_id: int,
        session_jti: str,
        action: str,
        params_hash: str,
        now: float | None = None,
    ) -> bool:
        ts = float(time.time() if now is None else now)
        tok = str(confirm_token or "").strip()
        if not tok:
            return False

        def _op(con: sqlite3.Connection) -> bool:
            cur = con.execute(
                """
                UPDATE action_confirmations
                SET used_at = ?
                WHERE confirm_token = ?
                  AND user_id = ?
                  AND session_jti = ?
                  AND action = ?
                  AND params_hash = ?
                  AND used_at IS NULL
                  AND expires_at > ?
                """,
                (ts, tok, int(user_id), str(session_jti or ""), str(action)[:64], str(params_hash)[:128], ts),
            )
            return cur.rowcount == 1

        return bool(self._with_conn(True, _op))

    def prepare_v115_rollback(
        self,
        export_dir: str,
        *,
        owner_id: int | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Archive v1.1.6 RBAC/approval tables and revoke non-OWNER v1.1.6 sessions before v1.1.5 code restore."""
        ts = float(time.time() if now is None else now)
        os.makedirs(export_dir, exist_ok=True)
        archive_path = os.path.join(export_dir, f"v116_rbac_archive_{int(ts)}.json")

        def _op(con: sqlite3.Connection) -> tuple[dict[str, Any], list[int]]:
            snap = {
                "archived_at": ts,
                "user_roles": [dict(r) for r in con.execute("SELECT * FROM user_roles").fetchall()],
                "role_grants": [dict(r) for r in con.execute("SELECT * FROM role_grants").fetchall()],
                "approval_requests": [dict(r) for r in con.execute("SELECT * FROM approval_requests").fetchall()],
                "role_audit_log": [dict(r) for r in con.execute("SELECT * FROM role_audit_log").fetchall()],
            }
            uid_rows = con.execute(
                """
                SELECT DISTINCT user_id FROM user_roles
                WHERE role != 'OWNER'
                UNION
                SELECT DISTINCT user_id FROM role_grants
                WHERE role != 'OWNER'
                """
            ).fetchall()
            revoked_uids: list[int] = []
            for r in uid_rows:
                uid = int(r["user_id"])
                if owner_id is not None and uid == int(owner_id):
                    continue
                self._revoke_user_sessions_in_tx(con, uid, ts, ts, "rollback_to_v115")
                revoked_uids.append(uid)
            con.execute(
                """
                UPDATE approval_requests
                SET status = 'CANCELLED', decision = 'rollback_to_v115', decided_at = ?, callback_nonce = ?
                WHERE status IN ('PENDING', 'AWAITING_PERM_CONFIRM')
                """,
                (ts, secrets.token_hex(6)),
            )
            return snap, revoked_uids

        snap, revoked_uids = self._with_conn(True, _op)
        self.checkpoint_wal_strict("TRUNCATE")
        tmp = f"{archive_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, json.dumps(snap, ensure_ascii=False, indent=2).encode("utf-8"))
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)
        os.replace(tmp, archive_path)
        return {
            "archive_path": archive_path,
            "revoked_non_owner_user_ids": revoked_uids,
            "user_roles_count": len(snap["user_roles"]),
            "role_grants_count": len(snap["role_grants"]),
            "approval_requests_count": len(snap["approval_requests"]),
            "audit_log_count": len(snap["role_audit_log"]),
        }


def new_id(prefix: str = "") -> str:
    tok = uuid.uuid4().hex[:16]
    return f"{prefix}{tok}" if prefix else tok
