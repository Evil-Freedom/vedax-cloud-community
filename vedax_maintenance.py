#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VedaX Maintenance Agent — deterministic maintenance tasks (no LLM).

Design constraints:
  * No arbitrary shell. Every action is a named Runbook with a fixed step list.
  * All execution happens server-side (worker), never in the Android WebView.
  * State lives in SQLite so a dashboard restart cannot lose a running task.
  * One worker executes a task at a time; leases + idempotency keys prevent duplicates.
  * The worker may repair only the instance monitoring policy, with a matching
    digest, explicit OWNER approval and the local recovery flag enabled.
"""
from __future__ import annotations

import json
import hashlib
import os
import re
import secrets
import shutil
import socket
import sqlite3
import threading
import time
from pathlib import Path
import community_monitor as monitor
from typing import Any, Callable

import vedax_capabilities
import vedax_redact
from vedax_sqlite import open_sqlite

# ------------------------------------------------------------------ constants
STATUS_QUEUED = "QUEUED"
STATUS_PRECHECK = "PRECHECK"
STATUS_AWAITING = "AWAITING_APPROVAL"
STATUS_RUNNING = "RUNNING"
STATUS_VERIFYING = "VERIFYING"
STATUS_SUCCEEDED = "SUCCEEDED"
STATUS_FAILED = "FAILED"
STATUS_ROLLING_BACK = "ROLLING_BACK"
STATUS_ROLLED_BACK = "ROLLED_BACK"
STATUS_BLOCKED = "BLOCKED"
STATUS_CANCELLED = "CANCELLED"
STATUS_SKIPPED = "SKIPPED"

ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_PRECHECK, STATUS_AWAITING, STATUS_RUNNING, STATUS_VERIFYING, STATUS_ROLLING_BACK)
TERMINAL_STATUSES = (STATUS_SUCCEEDED, STATUS_FAILED, STATUS_ROLLED_BACK, STATUS_BLOCKED, STATUS_CANCELLED)

ROLE_RANK = {"VIEWER": 1, "ADMIN": 2, "OWNER": 3}
SCOPE_OPS = "dashboard.ops"
SCOPE_OWNER = "owner.manage"

DEFAULT_DB = os.path.join(os.environ.get("VC_DATA", ".local"), "state.sqlite3")
VEDAX_UNITS = ("monitor",)
RESTARTABLE_UNITS = ()

# Short-lived, non-user-specific caches. Integrity checks scan the whole DB and
# are the dominant cost of /health and /summary, so they get a longer TTL.
HEALTH_CACHE_TTL = 15.0
SUMMARY_CACHE_TTL = 10.0
#: The hub badge answers "is maintenance failing now", so it only counts tasks
#: that finished inside this window; older failures stay in the history counts.
RECENT_WINDOW_SEC = 86400.0
BACKUP_CACHE_TTL = 30.0
INTEGRITY_CACHE_TTL = 60.0
_HEALTH_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_SUMMARY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_BACKUP_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_INTEGRITY_CACHE: dict[str, tuple[float, str]] = {}
_HEALTH_LOCK = threading.Lock()
_SUMMARY_LOCK = threading.Lock()
_BACKUP_LOCK = threading.Lock()
_INTEGRITY_LOCK = threading.Lock()


def _integrity_check(path: str) -> tuple[str, bool]:
    """PRAGMA integrity_check with a short TTL; returns (value, from_cache)."""
    now = time.time()
    with _INTEGRITY_LOCK:
        hit = _INTEGRITY_CACHE.get(path)
        if hit and now - hit[0] <= INTEGRITY_CACHE_TTL:
            return hit[1], True
    try:
        con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            value = str(con.execute("PRAGMA integrity_check").fetchone()[0])
        finally:
            con.close()
    except (OSError, sqlite3.Error) as exc:
        value = "error:" + type(exc).__name__
    with _INTEGRITY_LOCK:
        _INTEGRITY_CACHE[path] = (now, value)
    return value, False


def invalidate_maintenance_caches() -> None:
    with _HEALTH_LOCK:
        _HEALTH_CACHE.clear()
    with _SUMMARY_LOCK:
        _SUMMARY_CACHE.clear()
    with _BACKUP_LOCK:
        _BACKUP_CACHE.clear()
    with _INTEGRITY_LOCK:
        _INTEGRITY_CACHE.clear()

SECRET_RE = re.compile(r"\d{6,}:[A-Za-z0-9_-]{20,}")
KEYISH_RE = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|authorization)\s*[=:]\s*\S+")
"""Legacy patterns kept for importers; `redact()` now uses vedax_redact."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS maint_tasks(
    task_id TEXT PRIMARY KEY,
    runbook_id TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    requested_by INTEGER NOT NULL,
    requested_role TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    approval_required INTEGER NOT NULL DEFAULT 0,
    approved_by INTEGER,
    approved_at REAL,
    approval_expires_at REAL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    deadline_at REAL,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_expires_at REAL,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 1,
    result_json TEXT NOT NULL DEFAULT '{}',
    error_code TEXT NOT NULL DEFAULT '',
    error_detail TEXT NOT NULL DEFAULT '',
    rollback_status TEXT NOT NULL DEFAULT '',
    log_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_maint_tasks_status ON maint_tasks(status, created_at);
CREATE INDEX IF NOT EXISTS idx_maint_tasks_requester ON maint_tasks(requested_by, created_at);

CREATE TABLE IF NOT EXISTS maint_steps(
    task_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    started_at REAL,
    finished_at REAL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(task_id, seq)
);

CREATE TABLE IF NOT EXISTS maint_audit(
    audit_id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    actor_user_id INTEGER NOT NULL,
    action TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    runbook_id TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_maint_audit_ts ON maint_audit(ts DESC);

CREATE TABLE IF NOT EXISTS maint_restart_state(
    unit TEXT PRIMARY KEY,
    last_started_at REAL,
    last_finished_at REAL,
    last_status TEXT NOT NULL DEFAULT '',
    cooldown_until REAL,
    window_start REAL,
    window_count INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    circuit_until REAL,
    active_owner TEXT NOT NULL DEFAULT '',
    active_until REAL
);

CREATE TABLE IF NOT EXISTS maint_runbook_state(
    runbook_id TEXT PRIMARY KEY,
    last_started_at REAL,
    last_finished_at REAL,
    last_status TEXT NOT NULL DEFAULT '',
    cooldown_until REAL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS maint_leases(
    lease_name TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    lease_gen INTEGER NOT NULL DEFAULT 1,
    expires_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS maint_auto_events(
    event_id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_maint_auto_ts ON maint_auto_events(ts DESC);
"""


def _now(now: float | None = None) -> float:
    return float(time.time() if now is None else now)


def _new_id(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(18)


def _lease_owner_alive(owner: str) -> bool:
    """True unless the owner is a process on THIS host that no longer exists."""
    from vedax_state import _lease_owner_alive as alive
    return alive(owner)


def redact(text: Any, limit: int = 800) -> str:
    return vedax_redact.redact_text(text, limit=limit)


def _json_load(raw: str, default: Any) -> Any:
    try:
        return json.loads(raw or "")
    except (TypeError, ValueError):
        return default


def _json_dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _probe_lease_status(probe: Any) -> dict[str, Any]:
    """Use the structured probe when available; derive a safe state for test doubles."""
    fn = getattr(probe, "bot_lease_status", None)
    if callable(fn):
        return fn()
    data = probe.bot_leases() or {}
    rows = data.get("leases") or []
    now = time.time()
    skew = float(os.environ.get("VEDAX_BOT_LEASE_CLOCK_SKEW", "2") or 2)
    active = [r for r in rows if float(r.get("expires_at") or 0) > now - skew]
    if data.get("error"):
        state = "UNKNOWN"
    elif not rows:
        state = "MISSING"
    elif len(active) > 1:
        state = "CONFLICT"
    elif len(active) == 1:
        state = "ACTIVE"
    else:
        state = "STALE"
    return {"state": state, "leases": rows, "active": active, "stale": [],
            "outcome": data.get("error") or "", "attempts": 0}


class MaintenanceError(RuntimeError):
    def __init__(self, code: str, message: str = "", http_status: int = 400):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.http_status = int(http_status)


class MaintenanceBlocked(MaintenanceError):
    """A deliberate safety-policy refusal, not a crash. Rendered as BLOCKED."""

    blocked = True


# Per-step hard caps (seconds). The runbook timeout still bounds the whole task.
STEP_TIMEOUTS: dict[str, float] = {
    "services": 8.0, "api": 5.0, "database": 8.0, "bot_lease": 8.0,
    "resources": 5.0, "backup": 8.0, "version": 8.0,
    "precheck_space": 5.0, "snapshot_db": 60.0, "copy_code": 20.0,
    "manifest": 20.0, "verify": 60.0,
    "policy": 3.0, "restart_loop": 5.0, "preflight": 20.0, "restart": 80.0,
    "verify": 40.0,
    "locate": 8.0, "sqlite_probe": 10.0,
}
DEFAULT_STEP_TIMEOUT = 20.0


# ------------------------------------------------------------------ runbooks
RUNBOOKS: dict[str, dict[str, Any]] = {
    "health_check": {
        "title": "完整健康检查",
        "description": "检查本机采样、运行时、SQLite、资源、备份与版本。",
        "risk": "low",
        "read_only": True,
        "min_role": "ADMIN",
        "approval_required": False,
        "cooldown_sec": 0,
        "timeout_sec": 45,
        "max_attempts": 1,
        "params": {},
        "steps": ["services", "api", "database", "resources", "backup", "version"],
    },
    "sqlite_check": {
        "title": "SQLite 完整性诊断",
        "description": "只读检查数据库完整性、WAL 模式、文件与索引状态。",
        "risk": "low",
        "read_only": True,
        "min_role": "ADMIN",
        "approval_required": False,
        "cooldown_sec": 30,
        "timeout_sec": 30,
        "max_attempts": 1,
        "params": {},
        "steps": ["open_readonly", "integrity", "wal", "storage"],
    },
    "backup_verify": {
        "title": "备份完整性检查",
        "description": "检查备份目录、SHA256 清单与 SQLite 快照完整性。只读。",
        "risk": "low",
        "read_only": True,
        "min_role": "ADMIN",
        "approval_required": False,
        "cooldown_sec": 60,
        "timeout_sec": 60,
        "max_attempts": 1,
        "params": {},
        "steps": ["locate", "manifest", "sqlite_probe"],
    },
    "secure_backup": {
        "title": "安全备份",
        "description": "检查空间与权限后，用 SQLite 在线备份 API 创建 VedaX 专用备份并生成 SHA256。",
        "risk": "medium",
        "read_only": False,
        "min_role": "OWNER",
        "approval_required": True,
        "cooldown_sec": 3600,
        "timeout_sec": 300,
        "max_attempts": 1,
        "params": {},
        "steps": ["precheck_space", "snapshot_db", "copy_code", "manifest", "verify"],
        "rollback": ["remove_partial_backup"],
    },
    "policy_recovery": {
        "title": "恢复监控阈值",
        "description": "备份损坏的本机采样策略，恢复初始化基准并重新验证。失败自动还原原文件。",
        "risk": "medium",
        "read_only": False,
        "min_role": "OWNER",
        "approval_required": True,
        "cooldown_sec": 0,
        "timeout_sec": 40,
        "max_attempts": 1,
        "params": {"digest": {"type": "text", "required": True}},
        "steps": ["preflight", "backup", "apply", "verify"],
        "rollback": ["restore_policy"],
    },
    "version_check": {
        "title": "版本与回滚点检查",
        "description": "检查当前部署目录、代码哈希与可用的回滚点。只读。",
        "risk": "low",
        "read_only": True,
        "min_role": "ADMIN",
        "approval_required": False,
        "cooldown_sec": 30,
        "timeout_sec": 30,
        "max_attempts": 1,
        "params": {},
        "steps": ["current", "hashes", "rollback_points"],
    },
}


def _caps(ctx: dict | None) -> set[str] | None:
    if not isinstance(ctx, dict) or "capabilities" not in ctx:
        return None
    return set(ctx.get("capabilities") or ())


def require_capability(ctx: dict | None, capability: str) -> None:
    caps = _caps(ctx)
    if caps is not None and capability not in caps:
        raise MaintenanceError("capability_required", f"缺少功能权限：{capability}", 403)


# ------------------------------------------------------------------ probe
class SystemProbe:
    """Instance-local, no process control or discovery of other installations."""

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or os.environ.get("VEDAX_STATE_DB") or DEFAULT_DB
        self.home = Path(self.db_path).resolve().parent
        self.backup_dir = str(self.home / "backups")
        self.code_dir = os.path.dirname(os.path.abspath(__file__))
        self.allow_restart = False

    def service_states(self):
        return {"monitor": monitor.worker_state(self.db_path)}

    def restart_counts(self):
        return {}

    def api_health(self):
        return monitor.readiness(self.db_path)

    def sqlite_info(self) -> dict[str, Any]:
        info: dict[str, Any] = {"db_path": "state.sqlite3"}
        integrity, integrity_cached = _integrity_check(self.db_path)
        info["integrity"] = integrity
        info["integrity_cached"] = integrity_cached
        try:
            con = sqlite3.connect(Path(self.db_path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
            con.row_factory = sqlite3.Row
            try:
                info["journal_mode"] = str(con.execute("PRAGMA journal_mode").fetchone()[0])
                info["page_count"] = int(con.execute("PRAGMA page_count").fetchone()[0])
                info["page_size"] = int(con.execute("PRAGMA page_size").fetchone()[0])
                try:
                    info["tables"] = [str(r[0]) for r in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                    ).fetchall()]
                except sqlite3.Error:
                    info["tables"] = []
            finally:
                con.close()
        except (OSError, sqlite3.Error) as exc:
            info["error"] = type(exc).__name__
        for suffix in ("", "-wal", "-shm"):
            path = self.db_path + suffix
            try:
                info["size" + (suffix or "_main")] = os.path.getsize(path)
            except OSError:
                info["size" + (suffix or "_main")] = -1
        return info

    def bot_processes(self):
        return []

    def bot_lease_status(self, **kwargs):
        return {"state": "UNKNOWN", "error": "no_poller", "active": [], "stale": []}

    def journal_errors(self, unit: str, minutes: int = 60) -> list[str]:
        with monitor.read(self.db_path) as con:
            return [r[0] for r in con.execute(
                "SELECT error_code FROM maint_tasks WHERE finished_at>=? AND error_code<>''"
                " ORDER BY finished_at DESC LIMIT 20", (time.time()-minutes*60,))]

    def resources(self):
        return monitor.resources(self.home)

    def version_info(self):
        info = {"code_dir": "community", "exists": Path(self.code_dir, "app.py").is_file(),
                "version": "1.0.0-rc.1", "rollback_points": []}
        for name in ("app.py", "vedax_state.py"):
            path = Path(self.code_dir, name)
            if path.is_file():
                info[name + "_sha256"] = _sha256_file(str(path))
        return info
    def _backup_entries(self) -> list[tuple[float, str]]:
        """Directories ordered by mtime (never by lexicographic name)."""
        out: list[tuple[float, str]] = []
        for name in os.listdir(self.backup_dir):
            path = os.path.join(self.backup_dir, name)
            if os.path.isdir(path):
                try:
                    out.append((os.path.getmtime(path), name))
                except OSError:
                    continue
        return sorted(out, reverse=True)

    def backup_info(self) -> dict[str, Any]:
        now = time.time()
        key = self.backup_dir
        with _BACKUP_LOCK:
            hit = _BACKUP_CACHE.get(key)
            if hit and now - hit[0] <= BACKUP_CACHE_TTL:
                cached = dict(hit[1])
                cached["cached"] = True
                cached["cache_age_s"] = round(now - hit[0], 1)
                return cached
        info = self._backup_info_uncached()
        with _BACKUP_LOCK:
            _BACKUP_CACHE[key] = (now, dict(info))
        info["cached"] = False
        return info

    def _backup_info_uncached(self) -> dict[str, Any]:
        info: dict[str, Any] = {"dir": "backups", "exists": os.path.isdir(self.backup_dir)}
        if not info["exists"]:
            return info
        try:
            entries = self._backup_entries()
            info["latest_any"] = entries[0][1] if entries else ""
            valid = [(m, n) for (m, n) in entries
                     if os.path.isfile(os.path.join(self.backup_dir, n, "SHA256SUMS"))
                     and os.path.isfile(os.path.join(self.backup_dir, n, "state.sqlite3"))]
            info["backups"] = [n for (_, n) in valid][:20]
            info["latest"] = valid[0][1] if valid else ""
            if not valid:
                info["db_integrity"] = "missing"
                return info
            latest = os.path.join(self.backup_dir, valid[0][1])
            info["latest_mtime"] = valid[0][0]
            info["latest_age_sec"] = int(time.time() - valid[0][0])
            manifest = os.path.join(latest, "SHA256SUMS")
            info["manifest_exists"] = os.path.isfile(manifest)
            db = os.path.join(latest, "state.sqlite3")
            info["db_exists"] = os.path.isfile(db)
            if info["db_exists"]:
                info["db_integrity"], info["db_integrity_cached"] = _integrity_check(db)
        except OSError as exc:
            info["error"] = type(exc).__name__
        return info

    def create_backup_dir(self) -> str:
        root = Path(self.backup_dir)
        if root.is_symlink() or root.resolve().parent != self.home:
            raise MaintenanceBlocked("backup_boundary", "备份目录异常", 409)
        os.makedirs(self.backup_dir, mode=0o700, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for _ in range(5):
            dest = os.path.join(self.backup_dir, "maint-%s-%s" % (stamp, secrets.token_hex(3)))
            try:
                os.makedirs(dest, exist_ok=False)
            except FileExistsError:
                continue
            os.chmod(dest, 0o700)
            return dest
        raise MaintenanceError("backup_dir_conflict", "无法创建唯一备份目录", 500)

    def snapshot_db(self, dest: str, *, deadline: float | None = None) -> dict[str, Any]:
        db_dest = os.path.join(dest, "state.sqlite3")
        src = sqlite3.connect(Path(self.db_path).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
        dst = sqlite3.connect(db_dest)
        if deadline is not None:
            src.set_progress_handler(lambda: 1 if time.time() > deadline else 0, 2000)
        try:
            src.backup(dst)
        except sqlite3.Error as exc:
            dst.close()
            src.close()
            try:
                os.unlink(db_dest)
            except OSError:
                pass
            if "interrupt" in str(exc).lower():
                raise MaintenanceError("timeout", "数据库快照超时", 408) from None
            raise MaintenanceError("backup_snapshot_failed",
                                   "数据库快照失败：%s" % type(exc).__name__, 500) from None
        finally:
            try:
                dst.close()
            except sqlite3.Error:
                pass
            try:
                src.close()
            except sqlite3.Error:
                pass
        os.chmod(db_dest, 0o600)
        con = sqlite3.connect(db_dest, timeout=5)
        try:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            con.execute("PRAGMA journal_mode=DELETE")
            integrity = str(con.execute("PRAGMA integrity_check").fetchone()[0])
        finally:
            con.close()
        for suffix in ("-wal", "-shm"):
            try:
                os.unlink(db_dest + suffix)
            except OSError:
                pass
        if integrity != "ok":
            raise MaintenanceError("backup_db_integrity", "备份数据库 integrity=%s" % integrity, 500)
        return {
            "db": os.path.basename(db_dest), "size": os.path.getsize(db_dest),
            "sha256": _sha256_file(db_dest), "integrity": integrity,
        }

    def copy_code(self, dest: str) -> dict[str, Any]:
        copied: list[str] = []
        names = ("app.py", "vedax_state.py", "vedax_capabilities.py",
                 "vedax_maintenance.py", "community_monitor.py")
        for name in names:
            path = os.path.join(self.code_dir, name)
            if os.path.isfile(path):
                target = os.path.join(dest, name)
                shutil.copy2(path, target)
                os.chmod(target, 0o600)
                copied.append(name)
        if not copied:
            raise MaintenanceError("backup_code_missing", "代码目录不可读或为空", 500)
        return {"dir": os.path.basename(dest), "files": copied}

    def write_manifest(self, dest: str) -> dict[str, Any]:
        names = sorted(n for n in os.listdir(dest)
                       if n != "SHA256SUMS" and not n.endswith(("-wal", "-shm"))
                       and os.path.isfile(os.path.join(dest, n)))
        if "state.sqlite3" not in names:
            raise MaintenanceError("backup_db_missing", "备份目录缺少 state.sqlite3", 500)
        lines = ["%s  %s" % (_sha256_file(os.path.join(dest, n)), n) for n in names]
        manifest = os.path.join(dest, "SHA256SUMS")
        with open(manifest, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(manifest, 0o600)
        return {"dir": os.path.basename(dest), "manifest": os.path.basename(manifest), "files": names}

    def verify_backup(self, dest: str) -> dict[str, Any]:
        """Re-read every file and recompute SHA-256; verify perms and DB integrity."""
        base = os.path.abspath(self.backup_dir)
        target = os.path.abspath(dest or "")
        if not target or not target.startswith(base + os.sep) or Path(target).resolve().parent != self.home / "backups":
            raise MaintenanceError("unsafe_backup_path", "备份路径不受信任", 403)
        if not os.path.isdir(target):
            raise MaintenanceError("backup_missing", "备份目录不存在：%s" % os.path.basename(target), 500)
        manifest = os.path.join(target, "SHA256SUMS")
        if not os.path.isfile(manifest):
            raise MaintenanceError("backup_manifest_missing", "备份缺少 SHA256SUMS", 500)
        entries: list[str] = []
        problems: list[str] = []
        with open(manifest, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(None, 1)
                if len(parts) != 2:
                    problems.append("清单行格式错误")
                    continue
                digest, name = parts[0].lower(), parts[1].lstrip("*").strip()
                if not name or "/" in name or "\\" in name:
                    problems.append("清单包含非法文件名")
                    continue
                path = os.path.join(target, name)
                if not os.path.isfile(path):
                    problems.append("缺少文件 %s" % name)
                    continue
                actual = _sha256_file(path)
                if actual != digest:
                    problems.append("%s SHA256 不匹配" % name)
                entries.append(name)
        if "state.sqlite3" not in entries:
            problems.append("清单缺少 state.sqlite3")
        if problems:
            raise MaintenanceError("backup_manifest_invalid", "；".join(problems[:4]), 500)
        perm_problems: list[str] = []
        if os.name == "posix":
            dir_mode = os.stat(target).st_mode & 0o777
            if dir_mode != 0o700:
                perm_problems.append("备份目录权限 %o（应为 700）" % dir_mode)
            for name in entries:
                mode = os.stat(os.path.join(target, name)).st_mode & 0o777
                if mode != 0o600:
                    perm_problems.append("%s 权限 %o（应为 600）" % (name, mode))
        db = os.path.join(target, "state.sqlite3")
        try:
            con = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
            try:
                integrity = str(con.execute("PRAGMA integrity_check").fetchone()[0])
            finally:
                con.close()
        except sqlite3.Error as exc:
            raise MaintenanceError("backup_db_unreadable", "备份数据库无法打开：%s" % type(exc).__name__, 500)
        if integrity != "ok":
            raise MaintenanceError("backup_db_integrity", "备份数据库 integrity=%s" % integrity, 500)
        if perm_problems:
            raise MaintenanceError("backup_permission", "；".join(perm_problems[:4]), 500)
        return {"dir": os.path.basename(target), "files": len(entries), "sha256": "ok", "integrity": integrity}

    def create_backup(self) -> dict[str, Any]:
        dest = self.create_backup_dir()
        snap = self.snapshot_db(dest)
        code = self.copy_code(dest)
        man = self.write_manifest(dest)
        return {
            "dir": os.path.basename(dest), "files": ["state.sqlite3"] + code["files"],
            "manifest": man["manifest"], "db_sha256": snap["sha256"],
            "db_integrity": snap["integrity"],
        }

    def remove_backup(self, path: str) -> None:
        base = os.path.abspath(self.backup_dir)
        target = os.path.abspath(path)
        if not target.startswith(base + os.sep) or "maint-" not in os.path.basename(target):
            raise MaintenanceError("unsafe_rollback_path", "回滚路径不受信任", 403)
        if os.path.isdir(target):
            shutil.rmtree(target)

class MaintenanceService:
    def __init__(self, db_path: str | None = None, *, probe: Any | None = None,
                 owner_id: int | None = None):
        self.db_path = db_path or os.environ.get("VEDAX_STATE_DB") or DEFAULT_DB
        self.probe = probe or SystemProbe(self.db_path)
        self.owner_id = owner_id
        try:
            vedax_capabilities.ensure_schema(self.db_path)
        except Exception:  # noqa: BLE001 - legacy/maintenance-only DBs continue
            pass
        self._ensure()

    # ---- db helpers
    def _connect(self) -> sqlite3.Connection:
        return open_sqlite(
            self.db_path,
            timeout=5.0,
            busy_timeout_ms=5000,
            isolation_level=None,
            wal=True,
            ensure_dir=True,
        )

    def _ensure(self) -> None:
        con = self._connect()
        try:
            con.executescript(SCHEMA)
        finally:
            con.close()

    @staticmethod
    def _role(ctx: dict | None) -> str:
        if not ctx:
            return "NONE"
        return str(ctx.get("role") or "VIEWER")

    @staticmethod
    def _has_ops(ctx: dict | None) -> bool:
        return bool(ctx) and SCOPE_OPS in set(ctx.get("scopes") or ())

    @staticmethod
    def _has_owner(ctx: dict | None) -> bool:
        return bool(ctx) and SCOPE_OWNER in set(ctx.get("scopes") or ())

    def _audit(self, con: sqlite3.Connection, actor: int, action: str, *, task_id: str = "",
               runbook_id: str = "", detail: dict | None = None) -> None:
        con.execute(
            "INSERT INTO maint_audit(audit_id, ts, actor_user_id, action, task_id, runbook_id, detail_json) "
            "VALUES(?,?,?,?,?,?,?)",
            (_new_id("mau_"), time.time(), int(actor or 0), action, task_id, runbook_id,
             _json_dump(detail or {})),
        )

    # ---- validation
    def _validate_params(self, runbook_id: str, params: dict | None) -> dict:
        rb = RUNBOOKS[runbook_id]
        spec: dict[str, dict] = rb.get("params") or {}
        clean: dict[str, Any] = {}
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise MaintenanceError("invalid_params", "params 必须是对象", 400)
        for key, value in params.items():
            if key not in spec:
                raise MaintenanceError("unknown_param", f"不支持的参数: {redact(key, 40)}", 400)
            rule = spec[key]
            if rule["type"] == "enum":
                if str(value) not in rule["values"]:
                    raise MaintenanceError("invalid_param_value", f"参数 {key} 取值非法", 400)
                clean[key] = str(value)
            else:
                clean[key] = redact(value, 120)
        for key, rule in spec.items():
            if rule.get("required") and key not in clean:
                raise MaintenanceError("missing_param", f"缺少参数 {key}", 400)
        if runbook_id == "policy_recovery" and not re.fullmatch("[a-f0-9]{64}", clean["digest"]):
            raise MaintenanceError("digest_required", "缺少有效的监控策略摘要", 400)
        return clean

    def _role_allowed(self, ctx: dict | None, rb: dict) -> bool:
        role = self._role(ctx)
        if ROLE_RANK.get(role, 0) < ROLE_RANK.get(rb["min_role"], 99):
            return False
        if not rb["read_only"] and not self._has_owner(ctx):
            return False
        if not rb["read_only"] and not self._has_ops(ctx):
            return False
        return True

    # ---- public read APIs
    def list_runbooks(self, ctx: dict | None) -> list[dict]:
        role = self._role(ctx)
        out = []
        for rid, rb in RUNBOOKS.items():
            out.append({
                "runbook_id": rid,
                "title": rb["title"],
                "description": rb["description"],
                "risk": rb["risk"],
                "read_only": bool(rb["read_only"]),
                "min_role": rb["min_role"],
                "approval_required": bool(rb["approval_required"]),
                "cooldown_sec": rb["cooldown_sec"],
                "timeout_sec": rb["timeout_sec"],
                "steps": list(rb["steps"]),
                "params": rb.get("params") or {},
                "allowed": self._role_allowed(ctx, rb),
                "role": role,
            })
        return out

    def health(self, ctx: dict | None) -> dict:
        key = "|".join((str(self.db_path),
                        str(getattr(self.probe, "db_path", "")),
                        str(getattr(self.probe, "code_dir", "")),
                        str(getattr(self.probe, "backup_dir", ""))))
        now = time.time()
        with _HEALTH_LOCK:
            hit = _HEALTH_CACHE.get(key)
            if hit and now - hit[0] <= HEALTH_CACHE_TTL:
                cached = dict(hit[1])
                cached["cached"] = True
                cached["cache_age_s"] = round(now - hit[0], 1)
                return cached
        data = self._health_compute(ctx)
        with _HEALTH_LOCK:
            _HEALTH_CACHE[key] = (now, dict(data))
        data["cached"] = False
        return data

    def _health_compute(self, ctx: dict | None) -> dict:
        checks: list[dict] = []
        now = time.time()

        def add(cid: str, ok: bool | None, summary: str, detail: Any = None, severity: str = ""):
            checks.append({
                "id": cid,
                "status": "OK" if ok is True else ("FAIL" if ok is False else "UNKNOWN"),
                "severity": severity or ("INFO" if ok else ("ERROR" if ok is False else "WARNING")),
                "summary": summary,
                "detail": detail if detail is None else _redact_obj(detail),
            })

        try:
            services = self.probe.service_states()
            for unit in VEDAX_UNITS:
                state = services.get(unit, "unknown")
                add(f"service:{unit}", None if state == "unknown" else state == "active",
                    f"{unit} = {services.get(unit, 'unknown')}", {"unit": unit, "state": services.get(unit)})
        except Exception as exc:  # noqa: BLE001
            add("service:probe", None, "服务探针失败", {"error": type(exc).__name__})

        try:
            code, body = self.probe.api_health()
            add("api:health", code == 200, f"HTTP {code}", {"status": code})
        except Exception as exc:  # noqa: BLE001
            add("api:health", None, "API 探针失败", {"error": type(exc).__name__})

        db = {}
        try:
            db = self.probe.sqlite_info()
            if db.get("error"):
                add("db:integrity", None, "数据库不可读", {"error": db["error"]})
            else:
                add("db:integrity", db.get("integrity") == "ok", f"integrity={db.get('integrity')}",
                    {"journal_mode": db.get("journal_mode")})
                add("db:wal", db.get("journal_mode") == "wal", f"journal_mode={db.get('journal_mode')}")
        except Exception as exc:  # noqa: BLE001
            add("db:probe", None, "数据库探针失败", {"error": type(exc).__name__})

        policy = monitor.policy_status(self.probe.home)
        add("policy:valid", policy["valid"], policy["message"], policy)
        res = {}
        try:
            res = self.probe.resources()
            for key, short in (("mem_pct", "mem"), ("disk_pct", "disk"), ("cpu_pct", "cpu")):
                value = res.get(key)
                limit = policy["effective"][short]
                add(f"res:{short}", value < limit if value is not None else None,
                    f"{short} {value}%" if value is not None else f"{short} 未采集",
                    {"limit": limit, "value": value})
        except Exception as exc:  # noqa: BLE001
            add("res:probe", None, "资源探针失败", {"error": type(exc).__name__})

        ver = {}
        try:
            ver = self.probe.version_info()
            add("version:code", bool(ver.get("exists")), "部署目录可读" if ver.get("exists") else "部署目录缺失",
                {"code_dir": ver.get("code_dir")})
        except Exception as exc:  # noqa: BLE001
            add("version:probe", None, "版本探针失败", {"error": type(exc).__name__})

        backup = {}
        try:
            backup = self.probe.backup_info()
            fresh = bool(backup.get("latest")) and (backup.get("latest_age_sec") or 10 ** 9) < 36 * 3600
            add("backup:fresh", fresh, backup.get("latest") or "无备份", {"age_sec": backup.get("latest_age_sec")})
            if backup.get("db_exists"):
                add("backup:integrity", backup.get("db_integrity") == "ok", f"backup integrity={backup.get('db_integrity')}")
        except Exception as exc:  # noqa: BLE001
            add("backup:probe", None, "备份探针失败", {"error": type(exc).__name__})

        fails = [c for c in checks if c["status"] == "FAIL"]
        unknowns = [c for c in checks if c["status"] == "UNKNOWN"]
        if fails:
            overall = "DEGRADED"
        elif unknowns or not checks:
            overall = "UNKNOWN"
        else:
            overall = "HEALTHY"

        last = None
        try:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT finished_at, runbook_id, status FROM maint_tasks "
                    "WHERE status IN ('SUCCEEDED','FAILED','ROLLED_BACK') ORDER BY finished_at DESC LIMIT 1"
                ).fetchone()
                last = dict(row) if row else None
            finally:
                con.close()
        except sqlite3.Error:
            last = None

        return {
            "ok": True,
            "overall": overall,
            "generated_at": now,
            "checks": checks,
            "resources": _redact_obj(res),
            "database": _redact_obj(db),
            "version": _redact_obj(ver),
            "backup": _redact_obj(backup),
            "last_maintenance": last,
            "rules": self.evaluate_rules(checks),
        }

    def summary(self, ctx: dict | None) -> dict:
        role = self._role(ctx)
        key = f"{self.db_path}|{role}"
        now = time.time()
        with _SUMMARY_LOCK:
            hit = _SUMMARY_CACHE.get(key)
            if hit and now - hit[0] <= SUMMARY_CACHE_TTL:
                cached = dict(hit[1])
                cached["cached"] = True
                cached["cache_age_s"] = round(now - hit[0], 1)
                return cached
        data = self._summary_compute(ctx)
        with _SUMMARY_LOCK:
            _SUMMARY_CACHE[key] = (now, dict(data))
        data["cached"] = False
        return data

    def _summary_compute(self, ctx: dict | None) -> dict:
        ver = self.probe.version_info()
        backup = self.probe.backup_info()
        con = self._connect()
        try:
            last = con.execute(
                "SELECT task_id, runbook_id, status, finished_at FROM maint_tasks "
                "ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            counts = {r["status"]: r["n"] for r in con.execute(
                "SELECT status, COUNT(*) AS n FROM maint_tasks GROUP BY status"
            ).fetchall()}
            # Whole-history counts are what the maintenance page lists, but they
            # must not drive the hub badge: one failed task keeps a healthy
            # system red forever. Publish a short window for "is it failing now".
            recent_cutoff = time.time() - RECENT_WINDOW_SEC
            recent = {r["status"]: r["n"] for r in con.execute(
                "SELECT status, COUNT(*) AS n FROM maint_tasks"
                " WHERE COALESCE(finished_at, created_at) >= ? GROUP BY status",
                (recent_cutoff,)
            ).fetchall()}
        finally:
            con.close()
        return {
            "ok": True,
            "module": "vedax-maintenance",
            "version": "1.0.0",
            "role": self._role(ctx),
            "deployed": True,
            "version_info": _redact_obj(ver),
            "backup": _redact_obj(backup),
            "last_task": dict(last) if last else None,
            "task_counts": counts,
            "task_counts_recent": recent,
            "recent_window_s": RECENT_WINDOW_SEC,
        }

    # ---- tasks
    def create_task(self, ctx: dict | None, runbook_id: str, params: dict | None,
                    idempotency_key: str = "", *, now: float | None = None) -> dict:
        ts = _now(now)
        if not ctx:
            raise MaintenanceError("unauthenticated", "未登录", 401)
        if ctx.get("blocked") or ctx.get("revoked"):
            raise MaintenanceError("revoked_session", "会话已撤销", 403)
        rid = str(runbook_id or "").strip()
        if rid not in RUNBOOKS:
            raise MaintenanceError("unknown_runbook", "未知的 Runbook", 400)
        rb = RUNBOOKS[rid]
        if not self._role_allowed(ctx, rb):
            raise MaintenanceError("forbidden", "当前角色无权执行该 Runbook", 403)
        if not idempotency_key:
            idempotency_key = _new_id("idem_")
        key = redact(idempotency_key, 80)
        clean = self._validate_params(rid, params)
        uid = int(ctx.get("user_id") or 0)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                ex = con.execute("SELECT * FROM maint_tasks WHERE idempotency_key = ?", (key,)).fetchone()
                if ex:
                    if (int(ex["requested_by"]) != uid or ex["runbook_id"] != rid
                            or _json_load(ex["params_json"], {}) != clean):
                        raise MaintenanceError("idempotency_conflict", "重复标识与原始请求不符", 409)
                    con.execute("COMMIT")
                    return {**dict(ex), "duplicate": True, "steps": self._steps(con, ex["task_id"])}
                if rid == "policy_recovery":
                    status_now = monitor.policy_status(self.probe.home)
                    if not status_now["repairable"] or clean["digest"] != status_now["digest"]:
                        raise MaintenanceError("not_repairable", "策略已变化、未授权或不可自动修复", 409)
                st = con.execute("SELECT cooldown_until FROM maint_runbook_state WHERE runbook_id = ?", (rid,)).fetchone()
                if st and st["cooldown_until"] and float(st["cooldown_until"]) > ts:
                    raise MaintenanceError("cooldown", "冷却中，请稍后再试", 429)
                active = con.execute(
                    "SELECT COUNT(*) FROM maint_tasks WHERE requested_by = ? AND status IN (%s)"
                    % ",".join("?" for _ in ACTIVE_STATUSES),
                    (uid, *ACTIVE_STATUSES),
                ).fetchone()[0]
                if int(active or 0) >= 3:
                    raise MaintenanceError("too_many_active", "活跃维护任务过多", 429)
                task_id = _new_id("mt_")
                approval = bool(rb["approval_required"])
                status = STATUS_AWAITING if approval else STATUS_QUEUED
                con.execute(
                    """INSERT INTO maint_tasks(
                        task_id, runbook_id, params_json, requested_by, requested_role, idempotency_key,
                        status, approval_required, approval_expires_at, created_at, updated_at,
                        deadline_at, max_attempts, log_json
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (task_id, rid, _json_dump(clean), uid, self._role(ctx), key, status,
                     1 if approval else 0, ts + 1800 if approval else None, ts, ts,
                     None, int(rb["max_attempts"]), "[]"),
                )
                for seq, name in enumerate(rb["steps"], start=1):
                    con.execute(
                        "INSERT INTO maint_steps(task_id, seq, name, status) VALUES(?,?,?,'PENDING')",
                        (task_id, seq, name),
                    )
                self._audit(con, uid, "task_created", task_id=task_id, runbook_id=rid,
                            detail={"risk": rb["risk"], "params": clean, "approval": approval})
                con.execute("COMMIT")
            except MaintenanceError:
                try:
                    con.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            except sqlite3.Error:
                con.execute("ROLLBACK")
                raise
            row = con.execute("SELECT * FROM maint_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return {**dict(row), "duplicate": False, "steps": self._steps(con, task_id)}
        finally:
            con.close()

    def _steps(self, con: sqlite3.Connection, task_id: str) -> list[dict]:
        return [dict(r) for r in con.execute(
            "SELECT seq, name, status, started_at, finished_at, detail_json FROM maint_steps "
            "WHERE task_id = ? ORDER BY seq", (task_id,)
        ).fetchall()]

    def _approval_status(self, row: dict, *, now: float | None = None) -> str:
        ts = time.time() if now is None else now
        if not int(row.get("approval_required") or 0):
            return "NOT_REQUIRED"
        code = str(row.get("error_code") or "")
        status = str(row.get("status") or "")
        if code == "approval_rejected":
            return "REJECTED"
        if code == "approval_expired":
            return "EXPIRED"
        if status == STATUS_AWAITING:
            exp = row.get("approval_expires_at")
            return "EXPIRED" if (exp and float(exp) <= ts) else "PENDING"
        if status == STATUS_CANCELLED:
            return "CANCELLED"
        if row.get("approved_by"):
            return "APPROVED"
        return "PENDING"

    def get_task(self, ctx: dict | None, task_id: str, *, include_log: bool = True) -> dict | None:
        if not ctx:
            raise MaintenanceError("unauthenticated", "未登录", 401)
        con = self._connect()
        try:
            row = con.execute("SELECT * FROM maint_tasks WHERE task_id = ?", (str(task_id),)).fetchone()
            if not row:
                return None
            if self._role(ctx) == "VIEWER" and int(row["requested_by"]) != int(ctx.get("user_id") or 0):
                raise MaintenanceError("forbidden", "无权查看该任务", 403)
            out = dict(row)
            out["approval_status"] = self._approval_status(out)
            out["steps"] = self._steps(con, out["task_id"])
            out["log"] = _json_load(out.get("log_json") or "[]", []) if include_log else []
            out["result"] = _json_load(out.get("result_json") or "{}", {})
            return out
        finally:
            con.close()

    def list_tasks(self, ctx: dict | None, limit: int = 20) -> list[dict]:
        if not ctx:
            raise MaintenanceError("unauthenticated", "未登录", 401)
        limit = max(1, min(100, int(limit or 20)))
        con = self._connect()
        try:
            cols = ("task_id, runbook_id, status, requested_by, requested_role, created_at, "
                    "started_at, finished_at, approval_required, approved_by, approved_at, "
                    "approval_expires_at, error_code, params_json, "
                    "(SELECT COUNT(*) FROM maint_steps s WHERE s.task_id = maint_tasks.task_id) "
                    "AS steps_total, "
                    "(SELECT COUNT(*) FROM maint_steps s WHERE s.task_id = maint_tasks.task_id "
                    "AND s.status = 'SUCCEEDED') AS steps_ok")
            if self._role(ctx) == "VIEWER":
                rows = con.execute(
                    "SELECT " + cols + " FROM maint_tasks WHERE requested_by = ? "
                    "ORDER BY created_at DESC LIMIT ?", (int(ctx.get("user_id") or 0), limit)
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT " + cols + " FROM maint_tasks ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["approval_status"] = self._approval_status(item)
                item["steps_total"] = int(item.get("steps_total") or 0)
                item["steps_ok"] = int(item.get("steps_ok") or 0)
                out.append(item)
            return out
        finally:
            con.close()

    def approve_task(self, ctx: dict | None, task_id: str, approve: bool = True, *, now: float | None = None) -> dict:
        ts = _now(now)
        if not ctx or not self._has_owner(ctx):
            raise MaintenanceError("owner_required", "仅 OWNER 可审批", 403)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                row = con.execute("SELECT * FROM maint_tasks WHERE task_id = ?", (str(task_id),)).fetchone()
                if not row:
                    raise MaintenanceError("not_found", "任务不存在", 404)
                if row["status"] != STATUS_AWAITING:
                    raise MaintenanceError("not_awaiting", "任务不在待审批状态", 409)
                if row["approval_expires_at"] and float(row["approval_expires_at"]) <= ts:
                    con.execute(
                        "UPDATE maint_tasks SET status=?, updated_at=?, finished_at=?, "
                        "error_code='approval_expired', error_detail=? WHERE task_id=?",
                        (STATUS_BLOCKED, ts, ts, "审批已过期（未在有效期内批准），任务不会执行", str(task_id)))
                    self._audit(con, int(ctx.get("user_id") or 0), "task_approval_expired", task_id=str(task_id),
                                runbook_id=str(row["runbook_id"]))
                    con.execute("COMMIT")
                    raise MaintenanceError("approval_expired", "审批已过期", 409)
                if approve:
                    con.execute(
                        "UPDATE maint_tasks SET status=?, approved_by=?, approved_at=?, updated_at=? WHERE task_id=?",
                        (STATUS_QUEUED, int(ctx.get("user_id") or 0), ts, ts, str(task_id)),
                    )
                    self._audit(con, int(ctx.get("user_id") or 0), "task_approved", task_id=str(task_id),
                                runbook_id=str(row["runbook_id"]))
                else:
                    con.execute(
                        "UPDATE maint_tasks SET status=?, approved_by=?, approved_at=?, updated_at=?, "
                        "finished_at=?, error_code='approval_rejected', error_detail=? WHERE task_id=?",
                        (STATUS_BLOCKED, int(ctx.get("user_id") or 0), ts, ts, ts,
                         "审批被 OWNER 拒绝（decided_by=%s），任务不会执行" % int(ctx.get("user_id") or 0),
                         str(task_id)),
                    )
                    self._audit(con, int(ctx.get("user_id") or 0), "task_rejected", task_id=str(task_id),
                                runbook_id=str(row["runbook_id"]),
                                detail={"decided_by": int(ctx.get("user_id") or 0)})
                con.execute("COMMIT")
            except MaintenanceError:
                try:
                    con.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            except sqlite3.Error:
                con.execute("ROLLBACK")
                raise
            row = con.execute("SELECT * FROM maint_tasks WHERE task_id = ?", (str(task_id),)).fetchone()
            return dict(row) if row else {}
        finally:
            con.close()

    def cancel_task(self, ctx: dict | None, task_id: str, *, now: float | None = None) -> dict:
        ts = _now(now)
        if not ctx:
            raise MaintenanceError("unauthenticated", "未登录", 401)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                row = con.execute("SELECT * FROM maint_tasks WHERE task_id = ?", (str(task_id),)).fetchone()
                if not row:
                    raise MaintenanceError("not_found", "任务不存在", 404)
                if int(row["requested_by"]) != int(ctx.get("user_id") or 0) and not self._has_owner(ctx):
                    raise MaintenanceError("forbidden", "无权取消该任务", 403)
                if row["status"] not in (STATUS_QUEUED, STATUS_AWAITING, STATUS_PRECHECK):
                    raise MaintenanceError("not_cancellable", "任务已开始，无法取消", 409)
                con.execute("UPDATE maint_tasks SET status=?, updated_at=?, finished_at=? WHERE task_id=?",
                            (STATUS_CANCELLED, ts, ts, str(task_id)))
                self._audit(con, int(ctx.get("user_id") or 0), "task_cancelled", task_id=str(task_id),
                            runbook_id=str(row["runbook_id"]))
                con.execute("COMMIT")
            except MaintenanceError:
                try:
                    con.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            except sqlite3.Error:
                con.execute("ROLLBACK")
                raise
            row = con.execute("SELECT * FROM maint_tasks WHERE task_id = ?", (str(task_id),)).fetchone()
            return dict(row) if row else {}
        finally:
            con.close()

    # ---- worker primitives
    def acquire_worker_lease(self, owner: str, *, ttl: float = 60.0, now: float | None = None) -> bool:
        ts = _now(now)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                row = con.execute("SELECT * FROM maint_leases WHERE lease_name='maintenance_worker'").fetchone()
                if row and str(row["owner_id"]) == owner and float(row["expires_at"]) > ts:
                    con.execute("UPDATE maint_leases SET expires_at=?, updated_at=? WHERE lease_name='maintenance_worker'",
                                (ts + ttl, ts))
                    con.execute("COMMIT")
                    return True
                if row and float(row["expires_at"]) > ts and str(row["owner_id"]) != owner:
                    if _lease_owner_alive(str(row["owner_id"])):
                        con.execute("COMMIT")
                        return False
                gen = (int(row["lease_gen"]) + 1) if row else 1
                con.execute(
                    "INSERT INTO maint_leases(lease_name, owner_id, lease_gen, expires_at, updated_at) "
                    "VALUES('maintenance_worker',?,?,?,?) "
                    "ON CONFLICT(lease_name) DO UPDATE SET owner_id=excluded.owner_id, "
                    "lease_gen=excluded.lease_gen, expires_at=excluded.expires_at, updated_at=excluded.updated_at",
                    (owner, gen, ts + ttl, ts),
                )
                con.execute("COMMIT")
                return True
            except Exception:
                con.execute("ROLLBACK")
                raise
        finally:
            con.close()

    def claim_task(self, owner: str, *, lease_ttl: float = 90.0, now: float | None = None) -> dict | None:
        ts = _now(now)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                con.execute(
                    "UPDATE maint_tasks SET status=?, finished_at=?, updated_at=?, "
                    "error_code='approval_expired', error_detail=? "
                    "WHERE status=? AND approval_expires_at IS NOT NULL AND approval_expires_at < ?",
                    (STATUS_BLOCKED, ts, ts, "审批已过期，任务不会执行", STATUS_AWAITING, ts),
                )
                con.execute(
                    "UPDATE maint_tasks SET status=?, finished_at=?, updated_at=?, error_code='lease_lost', "
                    "lease_owner='', lease_expires_at=NULL "
                    "WHERE status IN (?,?,?) AND lease_expires_at IS NOT NULL AND lease_expires_at < ? "
                    "AND attempt >= max_attempts",
                    (STATUS_FAILED, ts, ts, STATUS_PRECHECK, STATUS_RUNNING, STATUS_VERIFYING, ts),
                )
                # Reclaim expired running tasks that still have retries.
                con.execute(
                    "UPDATE maint_tasks SET status=?, lease_owner='', lease_expires_at=NULL, updated_at=? "
                    "WHERE status IN (?,?,?) AND lease_expires_at IS NOT NULL AND lease_expires_at < ? "
                    "AND attempt < max_attempts",
                    (STATUS_QUEUED, ts, STATUS_PRECHECK, STATUS_RUNNING, STATUS_VERIFYING, ts),
                )
                row = con.execute(
                    "SELECT * FROM maint_tasks WHERE status = ? ORDER BY created_at ASC LIMIT 1",
                    (STATUS_QUEUED,),
                ).fetchone()
                if not row:
                    con.execute("COMMIT")
                    return None
                rb = RUNBOOKS.get(str(row["runbook_id"])) or {}
                timeout_sec = float(rb.get("timeout_sec") or 300)
                con.execute(
                    "UPDATE maint_tasks SET status=?, lease_owner=?, lease_expires_at=?, attempt=attempt+1, "
                    "started_at=COALESCE(started_at,?), deadline_at=?, updated_at=? WHERE task_id=?",
                    (STATUS_PRECHECK, owner, ts + lease_ttl, ts, ts + timeout_sec, ts, row["task_id"]),
                )
                con.execute("COMMIT")
            except Exception:
                con.execute("ROLLBACK")
                raise
            return dict(con.execute("SELECT * FROM maint_tasks WHERE task_id=?", (row["task_id"],)).fetchone())
        finally:
            con.close()

    def _update_task(self, task_id: str, **fields) -> None:
        keys = list(fields)
        con = self._connect()
        try:
            con.execute(
                "UPDATE maint_tasks SET " + ", ".join(f"{k}=?" for k in keys) + " WHERE task_id=?",
                (*[fields[k] for k in keys], task_id),
            )
        finally:
            con.close()

    def _log(self, task_id: str, level: str, msg: str) -> None:
        con = self._connect()
        try:
            row = con.execute("SELECT log_json FROM maint_tasks WHERE task_id=?", (task_id,)).fetchone()
            logs = _json_load(row["log_json"] if row else "[]", [])
            logs.append({"ts": time.time(), "level": level, "msg": redact(msg, 500)})
            logs = logs[-200:]
            con.execute("UPDATE maint_tasks SET log_json=?, updated_at=? WHERE task_id=?",
                        (_json_dump(logs), time.time(), task_id))
        finally:
            con.close()

    def _step_update(self, task_id: str, seq: int, status: str, detail: Any = None) -> None:
        con = self._connect()
        try:
            now = time.time()
            if status == "RUNNING":
                con.execute("UPDATE maint_steps SET status=?, started_at=? WHERE task_id=? AND seq=?",
                            (status, now, task_id, seq))
            else:
                con.execute("UPDATE maint_steps SET status=?, finished_at=?, detail_json=? WHERE task_id=? AND seq=?",
                            (status, now, _json_dump(_redact_obj(detail or {})), task_id, seq))
        finally:
            con.close()

    def _skip_remaining_steps(self, task_id: str, reason: str = STATUS_BLOCKED) -> None:
        con = self._connect()
        try:
            now = time.time()
            con.execute(
                "UPDATE maint_steps SET status=?, finished_at=?, detail_json=? "
                "WHERE task_id=? AND status='PENDING'",
                (STATUS_SKIPPED, now, _json_dump({"reason": reason}), task_id),
            )
        finally:
            con.close()

    def _finish(self, task_id: str, status: str, result: dict | None = None, *, error_code: str = "",
                error_detail: str = "", rollback_status: str = "") -> None:
        ts = time.time()
        self._update_task(task_id, status=status, finished_at=ts, updated_at=ts,
                          result_json=_json_dump(result or {}), error_code=error_code,
                          error_detail=redact(error_detail, 800), rollback_status=rollback_status,
                          lease_owner="", lease_expires_at=None)
        rb_id = ""
        con = self._connect()
        try:
            row = con.execute("SELECT runbook_id FROM maint_tasks WHERE task_id=?", (task_id,)).fetchone()
            rb_id = str(row["runbook_id"]) if row else ""
            if rb_id in RUNBOOKS:
                rb = RUNBOOKS[rb_id]
                blocked = status == STATUS_BLOCKED
                cooldown = ts + (0 if blocked else float(rb["cooldown_sec"]))
                con.execute(
                    "INSERT INTO maint_runbook_state(runbook_id, last_started_at, last_finished_at, last_status, "
                    "cooldown_until, consecutive_failures) VALUES(?,?,?,?,?,?) "
                    "ON CONFLICT(runbook_id) DO UPDATE SET last_started_at=excluded.last_started_at, "
                    "last_finished_at=excluded.last_finished_at, last_status=excluded.last_status, "
                    "cooldown_until=excluded.cooldown_until, "
                    "consecutive_failures=CASE WHEN excluded.last_status='SUCCEEDED' THEN 0 "
                    "WHEN excluded.last_status='BLOCKED' THEN maint_runbook_state.consecutive_failures "
                    "ELSE maint_runbook_state.consecutive_failures + 1 END",
                    (rb_id, ts, ts, status, cooldown, 0),
                )
                self._audit(con, 0, "task_" + status.lower(), task_id=task_id, runbook_id=rb_id,
                            detail={"result": _redact_obj(result or {}), "error": error_code})
        finally:
            con.close()
        invalidate_maintenance_caches()

    # ---- execution
    def execute_claimed(self, task: dict, owner: str) -> str:
        task_id = str(task["task_id"])
        with monitor.read(self.db_path) as con:
            claim = con.execute("SELECT * FROM maint_tasks WHERE task_id=? AND lease_owner=?"
                                " AND status=? AND lease_expires_at>?", (task_id, owner, STATUS_PRECHECK, time.time())).fetchone()
        if not claim:
            raise MaintenanceError("stale_claim", "任务租约已变更", 409)
        task = dict(claim)
        rid = str(task["runbook_id"])
        rb = RUNBOOKS.get(rid)
        if not rb:
            self._finish(task_id, STATUS_FAILED, error_code="unknown_runbook")
            return STATUS_FAILED
        params = _json_load(task.get("params_json") or "{}", {})
        deadline = float(task.get("deadline_at") or (time.time() + rb["timeout_sec"]))
        required = vedax_capabilities.runbook_capability(rid, bool(rb["read_only"]),
                                                         bool(rb["approval_required"]))
        try:
            requester = int(task.get("requested_by") or 0)
            owner = self.owner_id if self.owner_id is not None else vedax_capabilities.resolve_owner_id()
            enforce = requester == owner or vedax_capabilities.known_user(self.db_path, requester)
            live = (vedax_capabilities.live_effective(self.db_path, requester, owner_id=owner)
                    if enforce else {"capabilities": (), "blocked": False})
            missing = not enforce or required not in set(live.get("capabilities") or ())
            if rb["approval_required"] and (not task.get("approval_required") or
                    not owner or requester != owner or int(task.get("approved_by") or 0) != owner):
                missing = True
            expired = False
            if bool(task.get("approval_required")):
                exp = task.get("approval_expires_at")
                expired = bool(exp and float(exp) <= time.time())
                approver = int(task.get("approved_by") or 0)
                if not expired and (approver == owner or vedax_capabilities.known_user(self.db_path, approver)):
                    acaps = vedax_capabilities.live_effective(self.db_path, approver,
                                                              owner_id=owner)
                    if "maintenance.approve" not in set(acaps.get("capabilities") or ()):
                        missing = True
            if live.get("blocked") or missing or expired:
                reason = "approval_expired" if expired else "permission_revoked"
                self._log(task_id, "error", f"permission recheck failed: {reason} ({required})")
                self._finish(task_id, STATUS_BLOCKED, error_code=reason,
                             error_detail=f"执行前权限复核失败：{required}")
                return STATUS_BLOCKED
        except Exception as exc:  # noqa: BLE001 - capability store failure fails closed
            self._finish(task_id, STATUS_BLOCKED, error_code="permission_recheck_unavailable",
                         error_detail=type(exc).__name__)
            return STATUS_BLOCKED
        step_ctx: dict[str, Any] = {}
        current_step = ""
        try:
            self._update_task(task_id, status=STATUS_RUNNING, updated_at=time.time())
            self._log(task_id, "info", f"runbook {rid} started")
            for seq, name in enumerate(rb["steps"], start=1):
                current_step = name
                now = time.time()
                if now > deadline:
                    raise MaintenanceError(
                        "timeout", "步骤 %s 开始前任务已超时（已运行 %.1fs）" % (name, now - float(task.get("started_at") or now)), 408)
                step_cap = float(STEP_TIMEOUTS.get(name, DEFAULT_STEP_TIMEOUT))
                step_deadline = min(deadline, now + step_cap)
                self._step_update(task_id, seq, "RUNNING")
                started = time.time()
                try:
                    detail = self._run_step(rid, name, params, task, step_ctx, deadline=step_deadline)
                except MaintenanceBlocked as exc:
                    self._step_update(task_id, seq, STATUS_BLOCKED,
                                      {"error": exc.code, "message": exc.message,
                                       "duration_ms": int((time.time() - started) * 1000)})
                    self._log(task_id, "warn", f"{name}: policy {exc.code} {exc.message}")
                    raise
                except MaintenanceError as exc:
                    self._step_update(task_id, seq, "FAILED",
                                      {"error": exc.code, "message": exc.message,
                                       "duration_ms": int((time.time() - started) * 1000)})
                    self._log(task_id, "error", f"{name}: {exc.code} {exc.message}")
                    raise
                except Exception as exc:  # noqa: BLE001
                    self._step_update(task_id, seq, "FAILED",
                                      {"error": type(exc).__name__,
                                       "duration_ms": int((time.time() - started) * 1000)})
                    self._log(task_id, "error", f"{name}: {type(exc).__name__}")
                    raise MaintenanceError("step_failed", type(exc).__name__, 500) from None
                elapsed = time.time() - started
                if isinstance(detail, dict):
                    detail = {**detail, "duration_ms": int(elapsed * 1000)}
                self._step_update(task_id, seq, "SUCCEEDED", detail)
                self._log(task_id, "info", f"{name} ok ({elapsed * 1000:.0f}ms)")
                self._update_task(task_id, lease_expires_at=time.time() + 90, updated_at=time.time())
                if time.time() > step_deadline:
                    raise MaintenanceError(
                        "timeout", "步骤 %s 耗时 %.1fs，超过该步骤上限 %.0fs" % (name, elapsed, step_cap), 408)
                if time.time() > deadline:
                    raise MaintenanceError(
                        "timeout", "步骤 %s 完成后任务超时（步骤耗时 %.1fs）" % (name, elapsed), 408)
            result = {"runbook_id": rid, "params": params, "finished_at": time.time()}
            self._finish(task_id, STATUS_SUCCEEDED, result=result)
            return STATUS_SUCCEEDED
        except MaintenanceBlocked as exc:
            self._skip_remaining_steps(task_id, STATUS_BLOCKED)
            self._log(task_id, "warn", f"policy blocked: {exc.code} {exc.message}")
            self._finish(task_id, STATUS_BLOCKED, error_code=exc.code,
                         error_detail=exc.message, rollback_status="NOT_REQUIRED")
            return STATUS_BLOCKED
        except MaintenanceError as exc:
            rolled = False
            needs_rollback = bool(rb.get("rollback")) and (rid != "policy_recovery" or step_ctx.get("applied"))
            if needs_rollback:
                self._update_task(task_id, status=STATUS_ROLLING_BACK, updated_at=time.time())
                try:
                    for rname in rb["rollback"]:
                        self._run_rollback_step(rid, rname, step_ctx)
                        self._log(task_id, "warn", f"rollback {rname} ok")
                    rolled = True
                except Exception as rexc:  # noqa: BLE001
                    self._log(task_id, "error", f"rollback failed: {type(rexc).__name__}")
            if rolled:
                self._finish(task_id, STATUS_ROLLED_BACK, error_code=exc.code,
                             error_detail=exc.message, rollback_status="ROLLED_BACK")
                return STATUS_ROLLED_BACK
            if needs_rollback:
                self._finish(task_id, STATUS_BLOCKED, error_code="rollback_failed", error_detail=exc.message, rollback_status="FAILED")
                return STATUS_BLOCKED
            self._finish(task_id, STATUS_FAILED, error_code=exc.code, error_detail=exc.message,
                         rollback_status="NOT_REQUIRED")
            return STATUS_FAILED

    def _run_step(self, rid: str, name: str, params: dict, task: dict, ctx: dict | None = None,
                  *, deadline: float | None = None) -> dict:
        probe = self.probe
        ctx = ctx if ctx is not None else {}
        if rid == "health_check":
            if name == "services":
                return {"services": probe.service_states(), "restarts": probe.restart_counts()}
            if name == "api":
                code, body = probe.api_health()
                if code != 200:
                    raise MaintenanceError("api_unreachable", f"HTTP {code}", 503)
                return {"status": code}
            if name == "database":
                info = probe.sqlite_info()
                if info.get("error"):
                    raise MaintenanceError("db_unreadable", str(info.get("error")), 503)
                if info.get("integrity") != "ok":
                    raise MaintenanceError("db_integrity", str(info.get("integrity")), 500)
                return {"integrity": info.get("integrity"), "journal_mode": info.get("journal_mode")}
            if name == "resources":
                res = probe.resources()
                if res.get("error"):
                    raise MaintenanceError("resources_unreadable", str(res.get("error")), 503)
                return res
            if name == "backup":
                return probe.backup_info()
            if name == "version":
                return probe.version_info()
        if rid == "sqlite_check":
            info = probe.sqlite_info()
            if name == "open_readonly":
                if info.get("error"):
                    raise MaintenanceError("db_unreadable", str(info.get("error")), 503)
                return {"tables": len(info.get("tables") or [])}
            if name == "integrity":
                if info.get("integrity") != "ok":
                    raise MaintenanceError("db_integrity", str(info.get("integrity")), 500)
                return {"integrity": info.get("integrity")}
            if name == "wal":
                return {"journal_mode": info.get("journal_mode")}
            if name == "storage":
                return {"sizes": {k: v for k, v in info.items() if k.startswith("size")}}
        if rid == "backup_verify":
            info = probe.backup_info()
            if name == "locate":
                if not info.get("exists") or not info.get("latest"):
                    raise MaintenanceError("backup_missing", "未找到包含 SHA256SUMS 与 state.sqlite3 的备份", 404)
                return {"latest": info.get("latest"), "age_sec": info.get("latest_age_sec")}
            if name == "manifest":
                if not info.get("manifest_exists"):
                    raise MaintenanceError("backup_manifest_missing", "缺少 SHA256SUMS", 422)
                return {"manifest": True}
            if name == "sqlite_probe":
                if not info.get("db_exists"):
                    raise MaintenanceError("backup_db_missing", "备份中无 state.sqlite3", 422)
                if info.get("db_integrity") != "ok":
                    raise MaintenanceError("backup_db_integrity",
                                           "backup integrity=%s" % (info.get("db_integrity") or "missing"), 500)
                return {"integrity": info.get("db_integrity")}
        if rid == "secure_backup":
            if name == "precheck_space":
                res = probe.resources()
                disk_pct = res["disk_pct"] if res.get("disk_pct") is not None else 100
                if disk_pct >= 90:
                    raise MaintenanceError("disk_full", "磁盘空间不足（已用 %s%%）" % disk_pct, 507)
                try:
                    db_path = getattr(probe, "db_path", "") or ""
                    need = (os.path.getsize(db_path) if db_path and os.path.isfile(db_path) else 0) * 2 + 16 * 1024 * 1024
                    free = shutil.disk_usage(probe.home).free
                    if free < need:
                        raise MaintenanceError(
                            "disk_full", "可用空间不足：需 %d MB，剩 %d MB" % (need // 1048576, free // 1048576), 507)
                except OSError:
                    pass
                return {"disk_pct": disk_pct}
            if name == "snapshot_db":
                dest = probe.create_backup_dir()
                ctx["created_backup"] = dest
                return probe.snapshot_db(dest, deadline=deadline)
            if name == "copy_code":
                dest = str(ctx.get("created_backup") or "")
                if not dest:
                    raise MaintenanceError("backup_context_missing", "备份目录未创建，步骤顺序异常", 500)
                return probe.copy_code(dest)
            if name == "manifest":
                dest = str(ctx.get("created_backup") or "")
                if not dest:
                    raise MaintenanceError("backup_context_missing", "备份目录未创建，步骤顺序异常", 500)
                return probe.write_manifest(dest)
            if name == "verify":
                dest = str(ctx.get("created_backup") or "")
                if not dest:
                    raise MaintenanceError("backup_context_missing", "备份目录未创建，步骤顺序异常", 500)
                return probe.verify_backup(dest)
        if rid == "policy_recovery":
            try:
                return monitor.repair_step(probe.home, task, params["digest"], name, ctx)
            except monitor.RepairRefused as error:
                raise MaintenanceBlocked("policy_conflict", str(error), 409) from None
        if rid == "version_check":
            ver = probe.version_info()
            if name == "current":
                if not ver.get("exists"):
                    raise MaintenanceError("code_dir_missing", "部署目录不存在", 404)
                return {"code_dir": ver.get("code_dir")}
            if name == "hashes":
                return {"app_sha256": ver.get("app.py_sha256"), "state_sha256": ver.get("vedax_state.py_sha256")}
            if name == "rollback_points":
                return {"points": ver.get("rollback_points") or []}
        raise MaintenanceError("unsupported_step", "未知步骤", 500)

    def _run_rollback_step(self, rid: str, name: str, ctx: dict) -> None:
        if rid == "policy_recovery" and name == "restore_policy":
            monitor.restore_policy(self.probe.home, ctx)
            return
        if rid == "secure_backup" and name == "remove_partial_backup":
            path = str(ctx.get("created_backup") or "")
            remover = getattr(self.probe, "remove_backup", None)
            if path and callable(remover):
                remover(path)
            return

    # ---- deterministic rules
    def evaluate_rules(self, checks: list[dict] | None = None) -> list[dict]:
        if checks is None:
            checks = self.health(None)["checks"]
        rules: list[dict] = []
        by_id = {c["id"]: c for c in checks}

        def add(rule_id: str, severity: str, action: str, message: str):
            rules.append({"rule_id": rule_id, "severity": severity, "action": action, "message": message})

        db = by_id.get("db:integrity")
        if db and db["status"] == "FAIL":
            add("db_integrity_failed", "CRITICAL", "manual", "数据库完整性异常，禁止自动修复，请人工处理")
        for unit in VEDAX_UNITS:
            c = by_id.get(f"service:{unit}")
            if c and c["status"] == "FAIL":
                action = "restart_candidate" if unit in RESTARTABLE_UNITS else "manual"
                add(f"service_down:{unit}", "CRITICAL", action, f"{unit} 未运行")
        if by_id.get("policy:valid", {}).get("status") == "FAIL":
            add("invalid_policy", "WARNING", "policy_recovery", "监控阈值文件无法通过校验，已使用安全默认值")
        for metric in ("mem", "disk", "cpu"):
            if by_id.get("res:" + metric, {}).get("status") == "FAIL":
                add("resource_" + metric, "WARNING", "diagnose", "采样达到告警阈值")
        backup = by_id.get("backup:fresh")
        if backup and backup["status"] == "FAIL":
            add("backup_overdue", "WARNING", "secure_backup", "尚无近期备份，可在维护页申请备份")
        api = by_id.get("api:health")
        if api and api["status"] == "FAIL":
            add("api_unhealthy", "WARNING", "diagnose", "API 健康检查失败，建议运行完整诊断")
        return rules

    def record_auto_recommendations(self, *, now: float | None = None) -> list[dict]:
        ts = _now(now)
        rules = self.evaluate_rules()
        con = self._connect()
        try:
            for r in rules:
                con.execute(
                    "INSERT INTO maint_auto_events(event_id, ts, rule_id, severity, action, detail_json) "
                    "VALUES(?,?,?,?,?,?)",
                    (_new_id("mae_"), ts, r["rule_id"], r["severity"], "recommend", _json_dump(r)),
                )
        finally:
            con.close()
        return rules


class MaintenanceWorker:
    def __init__(self, service: MaintenanceService, *, owner: str | None = None, interval: float = 1.0,
                 auto_interval: float = 300.0):
        self.svc = service
        self.owner = owner or "%s:%d:%s" % (socket.gethostname(), os.getpid(), secrets.token_hex(3))
        self.interval = float(interval)
        self.auto_interval = float(auto_interval)
        self._last_auto = 0.0

    def run_once(self, *, now: float | None = None) -> str | None:
        ts = _now(now)
        if not self.svc.acquire_worker_lease(self.owner, ttl=60.0, now=ts):
            return None
        task = self.svc.claim_task(self.owner, lease_ttl=90.0, now=ts)
        if task is None:
            return None
        return self.svc.execute_claimed(task, self.owner)

    def maybe_auto(self, *, now: float | None = None) -> list[dict] | None:
        ts = _now(now)
        if ts - self._last_auto < self.auto_interval:
            return None
        self._last_auto = ts
        return self.svc.record_auto_recommendations(now=ts)

    def run_forever(self, stop: Callable[[], bool] | None = None) -> None:
        while not (stop and stop()):
            try:
                self.run_once()
                self.maybe_auto()
            except Exception as exc:  # noqa: BLE001
                print("maintenance worker error:", type(exc).__name__, flush=True)
            time.sleep(self.interval)


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ks = str(k)
            if any(s in ks.lower() for s in ("token", "secret", "password", "cookie", "key")):
                out[ks] = "<redacted>"
            else:
                out[ks] = _redact_obj(v)
        return out
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    return obj


def _mask_lease(row: dict) -> dict:
    out = dict(row)
    owner = str(out.get("owner_id") or "")
    if owner:
        out["owner_id"] = "local-worker"
    return out


# ------------------------------------------------------------------ HTTP glue
def _read_json(handler, limit: int = 8192) -> dict:
    try:
        length = int(handler.headers.get("Content-Length") or 0)
    except ValueError:
        raise MaintenanceError("bad_body", "请求体非法", 400)
    if length <= 0 or length > limit:
        raise MaintenanceError("bad_body", "请求体非法", 400)
    try:
        payload = json.loads(handler.rfile.read(length).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise MaintenanceError("bad_json", "JSON 解析失败", 400)
    if not isinstance(payload, dict):
        raise MaintenanceError("bad_payload", "请求体必须是对象", 400)
    return payload


def _fail(handler, exc: MaintenanceError) -> None:
    handler._json(exc.http_status, {"ok": False, "code": exc.code, "error": exc.message})


def handle_get(handler, path: str, ctx: dict | None, db_path: str) -> bool:
    if not path.startswith("/api/maintenance"):
        return False
    svc = MaintenanceService(db_path)
    try:
        require_capability(ctx, "maintenance.read")
        if path == "/api/maintenance/health":
            handler._json(200, svc.health(ctx))
            return True
        if path == "/api/maintenance/summary":
            handler._json(200, svc.summary(ctx))
            return True
        if path == "/api/maintenance/runbooks":
            handler._json(200, {"ok": True, "runbooks": svc.list_runbooks(ctx)})
            return True
        if path == "/api/maintenance/tasks":
            from urllib.parse import parse_qs, urlsplit
            qs = parse_qs(urlsplit(handler.path).query)
            limit = int((qs.get("limit") or ["20"])[0])
            handler._json(200, {"ok": True, "tasks": svc.list_tasks(ctx, limit)})
            return True
        if path.startswith("/api/maintenance/tasks/"):
            task_id = path[len("/api/maintenance/tasks/"):].split("/", 1)[0]
            from urllib.parse import parse_qs, urlsplit
            qs = parse_qs(urlsplit(handler.path).query)
            include_log = (qs.get("include_log") or ["1"])[0] not in ("0", "false", "no")
            task = svc.get_task(ctx, task_id, include_log=include_log)
            if not task:
                handler._json(404, {"ok": False, "code": "not_found"})
            else:
                handler._json(200, {"ok": True, "task": task})
            return True
        handler._json(404, {"ok": False, "error": "not found"})
        return True
    except MaintenanceError as exc:
        _fail(handler, exc)
        return True
    except Exception:
        handler._json(503, {"ok": False, "code": "maintenance_unavailable"})
        return True


def handle_post(handler, path: str, ctx: dict | None, db_path: str) -> bool:
    if not path.startswith("/api/maintenance"):
        return False
    svc = MaintenanceService(db_path)
    try:
        if path == "/api/maintenance/tasks":
            payload = _read_json(handler)
            rid = str(payload.get("runbook_id") or "")
            rb = RUNBOOKS.get(rid)
            if rb:
                require_capability(ctx, vedax_capabilities.runbook_capability(
                    rid, bool(rb["read_only"]), bool(rb["approval_required"])))
            task = svc.create_task(
                ctx,
                str(payload.get("runbook_id") or ""),
                payload.get("params") or {},
                str(payload.get("idempotency_key") or ""),
            )
            handler._json(200, {"ok": True, "task": task})
            return True
        if path.startswith("/api/maintenance/tasks/") and path.endswith("/approve"):
            require_capability(ctx, "maintenance.approve")
            task_id = path[len("/api/maintenance/tasks/"):-len("/approve")].strip("/")
            payload = _read_json(handler)
            if type(payload.get("approve")) is not bool:
                raise MaintenanceError("explicit_decision", "请明确同意或拒绝", 400)
            task = svc.approve_task(ctx, task_id, approve=payload["approve"])
            handler._json(200, {"ok": True, "task": task})
            return True
        if path.startswith("/api/maintenance/tasks/") and path.endswith("/cancel"):
            require_capability(ctx, "maintenance.read")
            task_id = path[len("/api/maintenance/tasks/"):-len("/cancel")].strip("/")
            task = svc.cancel_task(ctx, task_id)
            handler._json(200, {"ok": True, "task": task})
            return True
        handler._json(404, {"ok": False, "error": "not found"})
        return True
    except MaintenanceError as exc:
        _fail(handler, exc)
        return True
    except Exception:
        handler._json(503, {"ok": False, "code": "maintenance_unavailable"})
        return True
