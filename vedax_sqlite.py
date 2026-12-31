#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared SQLite connection helper with per-inode WAL initialization caching.

Avoids repeating identical PRAGMA/directory boilerplate across VedaX modules and
skips redundant ``PRAGMA journal_mode = WAL`` handshakes on subsequent short-lived
connections to the same database file within a process.
"""
from __future__ import annotations

import os
import sqlite3
import threading

_LOCK = threading.Lock()
_WAL_READY: set[tuple[str, int, int, int]] = set()
_CHMOD_READY: set[tuple[str, int, int, int]] = set()
_VALID_SYNC = frozenset({"OFF", "NORMAL", "FULL", "EXTRA"})


def reset_wal_cache(db_path: str | None = None) -> None:
    """Clear cached WAL and chmod initialization state (primarily for tests)."""
    with _LOCK:
        if db_path is None:
            _WAL_READY.clear()
            _CHMOD_READY.clear()
        else:
            target = os.path.abspath(db_path)
            _WAL_READY.difference_update({k for k in _WAL_READY if k[0] == target})
            _CHMOD_READY.difference_update({k for k in _CHMOD_READY if k[0] == target})


def _inode_key(abspath: str) -> tuple[str, int, int, int] | None:
    try:
        st = os.stat(abspath)
        return (abspath, os.getpid(), int(st.st_dev), int(st.st_ino))
    except OSError:
        return None


def open_sqlite(
    db_path: str,
    *,
    timeout: float = 5.0,
    busy_timeout_ms: int | None = 5000,
    isolation_level: str | None = "DEFERRED",
    check_same_thread: bool = True,
    wal: bool = True,
    synchronous: str | None = None,
    foreign_keys: bool = False,
    ensure_dir: bool = False,
    chmod_600: bool = False,
) -> sqlite3.Connection:
    """Open a configured SQLite connection, closing it cleanly on setup error."""
    is_memory = db_path == ":memory:" or db_path.startswith("file::memory:")
    abspath = db_path if is_memory else os.path.abspath(db_path)
    key = None if is_memory else _inode_key(abspath)
    wal_ready = False
    chmod_ready = False
    if key is not None:
        with _LOCK:
            wal_ready = key in _WAL_READY
            chmod_ready = key in _CHMOD_READY

    if ensure_dir and not is_memory and not wal_ready:
        parent = os.path.dirname(abspath)
        if parent:
            os.makedirs(parent, exist_ok=True)

    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(
            db_path,
            timeout=timeout,
            isolation_level=isolation_level,
            check_same_thread=check_same_thread,
        )
        con.row_factory = sqlite3.Row
        if busy_timeout_ms is not None and busy_timeout_ms >= 0:
            con.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        wal_activated = False
        if wal and not wal_ready:
            row = con.execute("PRAGMA journal_mode = WAL").fetchone()
            wal_activated = bool(row and str(row[0]).lower() == "wal")
        if synchronous is not None:
            mode = synchronous.upper()
            if mode not in _VALID_SYNC:
                raise ValueError(f"invalid synchronous mode: {synchronous}")
            con.execute(f"PRAGMA synchronous = {mode}")
        if foreign_keys:
            con.execute("PRAGMA foreign_keys = ON")
        chmod_applied = False
        if chmod_600 and not is_memory and not chmod_ready:
            try:
                os.chmod(abspath, 0o600)
                chmod_applied = True
            except OSError:
                pass
        if not is_memory and (wal_activated or chmod_applied):
            post_key = _inode_key(abspath)
            if post_key is not None:
                with _LOCK:
                    if wal_activated:
                        _WAL_READY.add(post_key)
                    if chmod_applied:
                        _CHMOD_READY.add(post_key)
        return con
    except Exception:
        if con is not None:
            try:
                con.close()
            except Exception:  # noqa: BLE001
                pass
        raise
