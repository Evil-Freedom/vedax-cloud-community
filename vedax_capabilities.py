#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VedaX v1.2.1 capability registry (feature-level RBAC).

Layers on top of the existing roles (OWNER/ADMIN/VIEWER) and role_grants tables.
No second identity system: grants reference the same user ids and the same
SQLite state database.

Semantics:
    effective = role_defaults(role) | active_grants(user)
    effective ∩= role_ceiling(role)
    OWNER is built-in and always receives the full catalog.
    Blocked/banned users receive nothing.

Storage:
    user_capabilities(user_id, capability, granted_by, granted_at, expires_at, updated_at)
    user_capability_state(user_id, version, updated_at)
    capability_migrations(name, applied_at)

The UI never decides; it only renders what /api/capabilities returns.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from typing import Any, Iterable

ROLE_OWNER = "OWNER"
ROLE_ADMIN = "ADMIN"
ROLE_VIEWER = "VIEWER"
ROLE_PENDING = "PENDING"
ROLE_BANNED = "BANNED"
ROLE_REVOKED = "REVOKED"
ROLE_DENIED = "DENIED"

ROLE_RANK = {ROLE_VIEWER: 1, ROLE_ADMIN: 2, ROLE_OWNER: 3}
BLOCKED_ROLES = {ROLE_BANNED, ROLE_REVOKED, ROLE_DENIED}

GROUPS = ("监控", "运维", "数据管理", "更新与安全", "AI Agent", "用户与设备")

# min_role is the highest role that may ever hold the capability.
CATALOG: dict[str, dict[str, Any]] = {
    # monitoring
    "dashboard.read": {"label": "监控看板", "group": "监控", "min_role": ROLE_VIEWER,
                       "description": "查看实例总体状态与服务可达性"},
    "metrics.read": {"label": "历史指标", "group": "监控", "min_role": ROLE_VIEWER,
                     "description": "查看 CPU/内存/磁盘/流量趋势"},
    "alerts.read": {"label": "告警信息", "group": "监控", "min_role": ROLE_VIEWER,
                    "description": "查看活动告警与健康信号"},
    "services.read": {"label": "服务状态", "group": "监控", "min_role": ROLE_VIEWER,
                      "description": "查看受管服务与容器状态"},
    # ops
    "ops.read": {"label": "运维页（只读）", "group": "运维", "min_role": ROLE_VIEWER,
                 "description": "打开运维页并查看只读信息"},
    "ops.execute": {"label": "运维操作", "group": "运维", "min_role": ROLE_ADMIN,
                    "description": "执行受控运维动作（仍需二次确认）"},
    "maintenance.read": {"label": "维护中心", "group": "运维", "min_role": ROLE_VIEWER,
                         "description": "查看健康、Runbook 与任务历史"},
    "maintenance.diagnose": {"label": "只读诊断", "group": "运维", "min_role": ROLE_ADMIN,
                             "description": "提交只读诊断 Runbook"},
    "maintenance.backup": {"label": "备份任务", "group": "运维", "min_role": ROLE_OWNER,
                           "description": "发起安全备份（需 OWNER 审批）"},
    "maintenance.execute": {"label": "受控维护执行", "group": "运维", "min_role": ROLE_OWNER,
                            "description": "执行受控写操作 Runbook"},
    "maintenance.approve": {"label": "维护审批", "group": "运维", "min_role": ROLE_OWNER,
                            "description": "批准或拒绝维护任务"},
    # data management (read-only Chinese web console over Beszel/PocketBase)
    "db.read": {"label": "数据管理（只读）", "group": "数据管理", "min_role": ROLE_VIEWER,
                "description": "查看监控设备、历史采样、容器、告警与备份；只读，不开放任意 SQL，不授予 PocketBase 超管"},
    "db.records.create": {"label": "新增数据记录", "group": "数据管理", "min_role": ROLE_ADMIN,
                          "description": "在可编辑集合中新增记录"},
    "db.records.update": {"label": "修改数据记录", "group": "数据管理", "min_role": ROLE_ADMIN,
                          "description": "更新可编辑集合中的记录"},
    "db.records.delete": {"label": "删除数据记录", "group": "数据管理", "min_role": ROLE_ADMIN,
                          "description": "经确认后删除可编辑集合中的记录"},
    "db.import": {"label": "导入数据", "group": "数据管理", "min_role": ROLE_ADMIN,
                  "description": "校验并导入 CSV 或 JSON 记录"},
    "db.export": {"label": "导出数据", "group": "数据管理", "min_role": ROLE_ADMIN,
                  "description": "导出经过脱敏的数据"},
    "db.schema.manage": {"label": "数据结构管理", "group": "数据管理", "min_role": ROLE_OWNER,
                         "description": "管理自定义集合、字段与索引"},
    "db.backup": {"label": "数据库备份", "group": "数据管理", "min_role": ROLE_OWNER,
                  "description": "创建、校验和管理数据库备份"},
    "db.restore": {"label": "数据库恢复", "group": "数据管理", "min_role": ROLE_OWNER,
                   "description": "经确认后恢复已校验的数据库备份"},
    # updates / security guardian
    "updates.read": {"label": "更新中心（只读）", "group": "更新与安全", "min_role": ROLE_VIEWER,
                     "description": "查看 APK/Web Bundle 版本、校验状态、安装设备与发布历史"},
    "updates.manage": {"label": "更新发布管理", "group": "更新与安全", "min_role": ROLE_OWNER,
                       "description": "客户端安装上报与发布管理；签名发布仍由离线签名工具执行"},
    "security.read": {"label": "安全中心（只读）", "group": "更新与安全", "min_role": ROLE_VIEWER,
                      "description": "查看服务器漏洞、评分依据、端口与修复历史"},
    "security.scan": {"label": "发起安全扫描", "group": "更新与安全", "min_role": ROLE_ADMIN,
                      "description": "为受管主机排队只读扫描任务"},
    "security.remediate": {"label": "安全修复执行", "group": "更新与安全", "min_role": ROLE_OWNER,
                           "description": "经二次确认后执行白名单内的低风险安全更新"},
    "security.policy": {"label": "安全策略与通知", "group": "更新与安全", "min_role": ROLE_OWNER,
                        "description": "配置自动修复策略并测试邮件通知"},
    # agent
    "agent.chat": {"label": "AI 聊天", "group": "AI Agent", "min_role": ROLE_VIEWER,
                   "description": "打开 AI 助手并对话"},
    "agent.knowledge.read": {"label": "知识检索", "group": "AI Agent", "min_role": ROLE_VIEWER,
                             "description": "检索已授权的项目文档"},
    "agent.tools.read": {"label": "Agent 只读工具", "group": "AI Agent", "min_role": ROLE_ADMIN,
                         "description": "允许 Agent 调用健康/日志/任务等只读工具"},
    "agent.tools.execute": {"label": "Agent 工具执行", "group": "AI Agent", "min_role": ROLE_OWNER,
                            "description": "允许 Agent 发起维护任务或写操作"},
    "agent.model.select": {"label": "模型选择", "group": "AI Agent", "min_role": ROLE_ADMIN,
                           "description": "在已配置模型中选择"},
    # users/devices
    "users.read": {"label": "用户列表", "group": "用户与设备", "min_role": ROLE_OWNER,
                   "description": "查看用户、角色与授权状态"},
    "users.manage": {"label": "用户管理", "group": "用户与设备", "min_role": ROLE_OWNER,
                     "description": "授权/降级/封禁用户"},
    "roles.manage": {"label": "功能授权", "group": "用户与设备", "min_role": ROLE_OWNER,
                     "description": "修改用户的功能权限"},
    "sessions.revoke": {"label": "会话撤销", "group": "用户与设备", "min_role": ROLE_OWNER,
                        "description": "撤销用户或全部设备的会话"},
    "devices.manage": {"label": "设备管理", "group": "用户与设备", "min_role": ROLE_OWNER,
                       "description": "管理设备级安全操作"},
}

# Limit the role ceiling and permission editor to the APIs deployed in Community.
CATALOG = {k: v for k,v in CATALOG.items() if k.startswith(("agent.", "maintenance."))
           or k in {"dashboard.read", "metrics.read", "alerts.read", "services.read",
                    "ops.read", "security.read", "users.read", "roles.manage"}}
ALL_CAPABILITIES = frozenset(CATALOG)

# Baseline every non-owner gets at login.
# v1.2.0 behavior preserved for ADMIN; OWNER can revoke individual items via denies.
LEGACY_ADMIN = frozenset({
    "dashboard.read", "metrics.read", "alerts.read", "services.read",
    "ops.read", "ops.execute", "maintenance.read", "maintenance.diagnose",
    "agent.chat", "agent.knowledge.read", "agent.tools.read", "db.read",
    "updates.read", "security.read", "security.scan",
})

LEGACY_ADMIN &= ALL_CAPABILITIES

ROLE_DEFAULTS = {
    ROLE_VIEWER: frozenset({"dashboard.read"}),
    ROLE_ADMIN: LEGACY_ADMIN,
    ROLE_OWNER: ALL_CAPABILITIES,
}

DEPENDENCIES = {
    "metrics.read": ("dashboard.read",),
    "alerts.read": ("dashboard.read",),
    "services.read": ("dashboard.read",),
    "ops.read": ("dashboard.read",),
    "ops.execute": ("ops.read",),
    "maintenance.diagnose": ("maintenance.read",),
    "maintenance.backup": ("maintenance.read",),
    "maintenance.execute": ("maintenance.read",),
    "maintenance.approve": ("maintenance.read",),
    "db.read": ("dashboard.read",),
    "db.records.create": ("db.read",),
    "db.records.update": ("db.read",),
    "db.records.delete": ("db.read",),
    "db.import": ("db.read", "db.records.create"),
    "db.export": ("db.read",),
    "db.schema.manage": ("db.read",),
    "db.backup": ("db.read",),
    "db.restore": ("db.read", "db.backup"),
    "updates.manage": ("updates.read",),
    "security.scan": ("security.read",),
    "security.remediate": ("security.read", "security.scan"),
    "security.policy": ("security.read",),
    "agent.knowledge.read": ("agent.chat",),
    "agent.tools.read": ("agent.chat",),
    "agent.tools.execute": ("agent.chat", "agent.tools.read"),
    "agent.model.select": ("agent.chat",),
    "users.manage": ("users.read",),
    "roles.manage": ("users.read",),
    "sessions.revoke": ("users.read",),
    "devices.manage": ("users.read",),
}

PRESETS = {
    "monitor": ["dashboard.read", "metrics.read", "alerts.read", "services.read"],
    "ops_limited": ["dashboard.read", "metrics.read", "alerts.read", "services.read",
                    "ops.read", "maintenance.read", "maintenance.diagnose"],
    "agent_readonly": ["dashboard.read", "agent.chat", "agent.knowledge.read"],
    "db_readonly": ["dashboard.read", "db.read"],
    "db_editor": ["dashboard.read", "db.read", "db.records.create", "db.records.update", "db.export"],
    "updates_readonly": ["dashboard.read", "updates.read"],
    "security_readonly": ["dashboard.read", "security.read"],
    "security_operator": ["dashboard.read", "security.read", "security.scan"],
}

PRESETS = {k:v for k,v in PRESETS.items() if set(v) <= ALL_CAPABILITIES}

SCHEMA = """
CREATE TABLE IF NOT EXISTS user_capabilities (
    user_id INTEGER NOT NULL,
    capability TEXT NOT NULL,
    granted_by INTEGER NOT NULL DEFAULT 0,
    granted_at REAL NOT NULL,
    expires_at REAL,
    updated_at REAL NOT NULL,
    PRIMARY KEY(user_id, capability)
);
CREATE INDEX IF NOT EXISTS idx_user_capabilities_exp ON user_capabilities(expires_at);

CREATE TABLE IF NOT EXISTS user_capability_denies (
    user_id INTEGER NOT NULL,
    capability TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY(user_id, capability)
);

CREATE TABLE IF NOT EXISTS user_capability_state (
    user_id INTEGER PRIMARY KEY,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS capability_migrations (
    name TEXT PRIMARY KEY,
    applied_at REAL NOT NULL
);
"""

MIGRATION_NAME = "v121_capabilities"


class CapabilityError(RuntimeError):
    def __init__(self, code: str, message: str = "", http_status: int = 400):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.http_status = http_status


def resolve_owner_id() -> int | None:
    """The only OWNER is created by the local bootstrap command."""
    path = os.environ.get("VEDAX_STATE_DB")
    if not path or not os.path.isfile(path):
        return None
    from pathlib import Path
    con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        owners = con.execute("SELECT user_id FROM user_roles WHERE role='OWNER' AND banned=0").fetchall()
        return int(owners[0][0]) if len(owners) == 1 else None
    finally:
        con.close()


def _now(now: float | None = None) -> float:
    return float(time.time() if now is None else now)


def _connect(db_path: str) -> sqlite3.Connection:
    con = sqlite3.connect(db_path, timeout=10.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout = 8000")
    con.execute("PRAGMA journal_mode = WAL")
    return con


def ensure_schema(db_path: str) -> None:
    con = _connect(db_path)
    try:
        con.executescript(SCHEMA)
        con.commit()
    finally:
        con.close()


def with_dependencies(capabilities: Iterable[str]) -> set[str]:
    out = set(capabilities)
    changed = True
    while changed:
        changed = False
        for cap in list(out):
            for dep in DEPENDENCIES.get(cap, ()):
                if dep not in out:
                    out.add(dep)
                    changed = True
    return out


def dependents(capabilities: Iterable[str]) -> set[str]:
    roots = set(capabilities)
    out = set(roots)
    changed = True
    while changed:
        changed = False
        for cap, deps in DEPENDENCIES.items():
            if cap not in out and any(dep in roots or dep in out for dep in deps):
                out.add(cap)
                changed = True
    return out


def ceiling(role: str | None) -> frozenset[str]:
    rank = ROLE_RANK.get(str(role or "").upper(), 0)
    if rank >= ROLE_RANK[ROLE_OWNER]:
        return ALL_CAPABILITIES
    return frozenset(c for c, meta in CATALOG.items()
                     if ROLE_RANK.get(meta["min_role"], 99) <= rank)


def defaults_for(role: str | None) -> frozenset[str]:
    return ROLE_DEFAULTS.get(str(role or "").upper(), frozenset())


# ------------------------------------------------------------------ live role
def live_role(db_path: str, user_id: int, *, now: float | None = None,
              session_jti: str = "", owner_id: int | None = None) -> tuple[str, bool, int]:
    """Read the same user_roles/role_grants tables the auth layer uses.

    Returns (effective_role, blocked, role_version). Used by worker/tool checks
    that cannot rely on a request-scoped ctx.
    """
    ts = _now(now)
    owner = int(owner_id) if owner_id is not None else resolve_owner_id()
    if owner is not None and int(user_id) == owner:
        return ROLE_OWNER, False, 0
    con = _connect(db_path)
    try:
        urow = con.execute("SELECT * FROM user_roles WHERE user_id=?", (int(user_id),)).fetchone()
        grows = con.execute(
            "SELECT * FROM role_grants WHERE user_id=? AND revoked_at IS NULL",
            (int(user_id),)).fetchall()
    finally:
        con.close()
    if not urow:
        return ROLE_PENDING, False, 0
    role = str(urow["role"] or ROLE_PENDING)
    rv = int(urow["role_version"] or 0)
    if int(urow["banned"] or 0) == 1 or role in BLOCKED_ROLES:
        return role, True, rv
    if role == ROLE_OWNER:
        return ROLE_OWNER, False, rv
    active_admin = False
    had_admin_grant = False
    for g in grows:
        if str(g["role"]) != ROLE_ADMIN:
            continue
        had_admin_grant = True
        gt = str(g["grant_type"])
        exp = g["expires_at"]
        if gt == "permanent" and g["revoked_at"] is None:
            active_admin = True
        elif gt == "temporary" and (exp is None or float(exp) > ts):
            active_admin = True
        elif gt == "session_only" and session_jti and str(g["session_jti"] or "") == session_jti:
            if exp is not None and float(exp) > ts:
                active_admin = True
    if active_admin:
        return ROLE_ADMIN, False, rv
    if role == ROLE_ADMIN and not had_admin_grant:
        return ROLE_ADMIN, False, rv
    if role == ROLE_ADMIN and had_admin_grant:
        return ROLE_VIEWER, False, rv
    if role == ROLE_VIEWER:
        return ROLE_VIEWER, False, rv
    return role, False, rv


def known_user(db_path: str, user_id: int) -> bool:
    """True when the state DB has an RBAC record for this user (or capability state)."""
    con = _connect(db_path)
    try:
        row = con.execute("SELECT 1 FROM user_roles WHERE user_id=?", (int(user_id),)).fetchone()
        if row:
            return True
        row = con.execute("SELECT 1 FROM user_capability_state WHERE user_id=?",
                          (int(user_id),)).fetchone()
        return bool(row)
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            return False   # legacy DB without RBAC/capability tables
        raise
    except sqlite3.Error:
        raise
    finally:
        con.close()


def _denies(con: sqlite3.Connection, uid: int) -> set[str]:
    try:
        rows = con.execute("SELECT capability FROM user_capability_denies WHERE user_id=?",
                           (int(uid),)).fetchall()
        return {str(r["capability"]) for r in rows}
    except sqlite3.OperationalError:
        return set()


def _grants(con: sqlite3.Connection, uid: int, ts: float) -> dict[str, dict[str, Any]]:
    rows = con.execute("SELECT * FROM user_capabilities WHERE user_id=?", (int(uid),)).fetchall()
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        exp = r["expires_at"]
        if exp is not None and float(exp) <= ts:
            continue
        out[str(r["capability"])] = {"expires_at": float(exp) if exp is not None else None,
                                     "granted_at": float(r["granted_at"] or 0),
                                     "updated_at": float(r["updated_at"] or 0),
                                     "granted_by": int(r["granted_by"] or 0)}
    return out


def _fingerprint(version: int, role_version: int, caps: set[str]) -> str:
    digest = hashlib.sha256(",".join(sorted(caps)).encode()).hexdigest()[:8]
    return f"{version}.{role_version}.{digest}"


def _version(con: sqlite3.Connection, uid: int) -> int:
    row = con.execute("SELECT version FROM user_capability_state WHERE user_id=?", (int(uid),)).fetchone()
    return int(row["version"]) if row else 1


def effective(db_path: str, user_id: int, role: str | None, *, now: float | None = None,
              blocked: bool = False) -> dict[str, Any]:
    """Return {capabilities, version, fingerprint, expires_at, grants}."""
    ts = _now(now)
    role_u = str(role or ROLE_PENDING).upper()
    con = _connect(db_path)
    try:
        ver = _version(con, user_id)
        rv_row = con.execute("SELECT role_version, banned FROM user_roles WHERE user_id=?",
                             (int(user_id),)).fetchone()
        role_ver = int(rv_row["role_version"]) if rv_row else 0
        if rv_row and int(rv_row["banned"] or 0) == 1:
            blocked = True
        if blocked or role_u in BLOCKED_ROLES:
            return {"capabilities": frozenset(), "version": ver,
                    "fingerprint": _fingerprint(ver, role_ver, set()),
                    "expires_at": None, "grants": {}}
        if role_u == ROLE_OWNER:
            return {"capabilities": ALL_CAPABILITIES, "version": ver,
                    "fingerprint": _fingerprint(ver, role_ver, set(ALL_CAPABILITIES)),
                    "expires_at": None, "grants": {}}
        grants = _grants(con, user_id, ts)
        denies = _denies(con, user_id)
        caps = (set(defaults_for(role_u)) | {c for c in grants if c in CATALOG}) - denies
        caps &= ceiling(role_u)
        changed = True
        while changed:
            changed = False
            for cid in list(caps):
                if any(dep not in caps for dep in DEPENDENCIES.get(cid, ())):
                    caps.discard(cid)
                    changed = True
        expiries = [g["expires_at"] for c, g in grants.items()
                    if c in caps and g["expires_at"] is not None]
        return {"capabilities": frozenset(caps), "version": ver,
                "fingerprint": _fingerprint(ver, role_ver, caps),
                "expires_at": min(expiries) if expiries else None,
                "grants": grants}
    finally:
        con.close()


def live_effective(db_path: str, user_id: int, *, now: float | None = None,
                   session_jti: str = "", owner_id: int | None = None) -> dict[str, Any]:
    role, blocked, _ = live_role(db_path, user_id, now=now, session_jti=session_jti,
                                 owner_id=owner_id)
    out = effective(db_path, user_id, role, now=now, blocked=blocked)
    out["role"] = role
    out["blocked"] = blocked
    return out


def catalog_payload(role: str | None, *, granted: dict[str, dict[str, Any]] | None = None,
                    denied: set[str] | None = None,
                    effective_caps: set[str] | None = None) -> list[dict[str, Any]]:
    allowed = ceiling(role)
    grants = granted or {}
    denied_set = denied or set()
    defaults = defaults_for(role)
    eff = effective_caps if effective_caps is not None else set()
    out = []
    for cid, meta in CATALOG.items():
        g = grants.get(cid)
        out.append({
            "capability": cid,
            "label": meta["label"],
            "description": meta["description"],
            "group": meta["group"],
            "min_role": meta["min_role"],
            "allowed": cid in allowed,
            "default": cid in defaults,
            "denied": cid in denied_set,
            "granted": cid in eff,
            "expires_at": (g or {}).get("expires_at"),
            "updated_at": (g or {}).get("updated_at"),
        })
    return out


def user_snapshot(db_path: str, user_id: int, *, now: float | None = None) -> dict[str, Any]:
    role, blocked, role_version = live_role(db_path, user_id, now=now)
    con = _connect(db_path)
    try:
        grants = _grants(con, int(user_id), _now(now))
        denies = _denies(con, int(user_id))
        version = _version(con, int(user_id))
    finally:
        con.close()
    eff = effective(db_path, user_id, role, now=now, blocked=blocked)
    return {
        "target_user_id": int(user_id),
        "role": role,
        "blocked": blocked,
        "role_version": role_version,
        "capabilities_version": version,
        "fingerprint": eff["fingerprint"],
        "capabilities": sorted(eff["capabilities"]),
        "grants": {k: v for k, v in grants.items() if k in CATALOG},
        "denied": sorted(denies),
        "catalog": catalog_payload(role, granted=grants, denied=denies,
                                   effective_caps=set(eff["capabilities"])),
    }


# ------------------------------------------------------------------ mutation
def _audit(con: sqlite3.Connection, actor: int, target: int, event: str, detail: dict) -> None:
    con.execute(
        "INSERT INTO role_audit_log(audit_id, ts, actor_user_id, target_user_id, event_type,"
        " grant_id, request_id, detail_json) VALUES(?,?,?,?,?,?,?,?)",
        ("cap_" + uuid.uuid4().hex[:18], time.time(), int(actor), int(target), event, "",
         "", json.dumps(detail, ensure_ascii=False)[:6000]),
    )


def _bump(con: sqlite3.Connection, uid: int) -> int:
    ts = _now()
    con.execute(
        "INSERT INTO user_capability_state(user_id, version, updated_at) VALUES(?,2,?)"
        " ON CONFLICT(user_id) DO UPDATE SET version=version+1, updated_at=excluded.updated_at",
        (int(uid), ts))
    return _version(con, uid)


def apply_changes(
    db_path: str,
    *,
    actor_user_id: int,
    actor_role: str,
    target_user_id: int,
    grant: Iterable[dict[str, Any]] = (),
    revoke: Iterable[str] = (),
    expires_at: float | None = None,
    mode: str = "patch",
    now: float | None = None,
) -> dict[str, Any]:
    """OWNER-only capability mutation. Validates ceilings and writes an audit row."""
    ts = _now(now)
    if str(actor_role or "").upper() != ROLE_OWNER:
        raise CapabilityError("owner_required", "仅 OWNER 可修改功能权限", 403)
    target_role, blocked, _ = live_role(db_path, target_user_id, now=ts)
    if target_role == ROLE_OWNER:
        raise CapabilityError("cannot_modify_owner", "OWNER 权限为内建，不可修改", 400)
    if blocked:
        raise CapabilityError("target_blocked", "目标用户已被封禁或撤销", 409)
    allowed = ceiling(target_role)
    wanted: dict[str, float | None] = {}
    for item in grant:
        if isinstance(item, str):
            cid, exp = item, expires_at
        elif isinstance(item, dict):
            cid = str(item.get("capability") or "")
            exp = item.get("expires_at")
            exp = float(exp) if exp not in (None, "", 0) else expires_at
        else:
            continue
        if cid not in CATALOG:
            raise CapabilityError("unknown_capability", f"未知权限：{cid[:40]}", 400)
        if cid not in allowed:
            raise CapabilityError("exceeds_role_ceiling",
                                  f"{CATALOG[cid]['label']} 超出 {target_role} 角色上限", 403)
        if exp is not None and float(exp) <= ts:
            raise CapabilityError("expiry_in_past", "到期时间必须晚于当前时间", 400)
        wanted[cid] = float(exp) if exp is not None else None
    if wanted:
        for cid in with_dependencies(wanted):
            if cid not in wanted:
                wanted[cid] = expires_at
    for cid in wanted:
        if cid not in allowed:
            raise CapabilityError("exceeds_role_ceiling",
                                  f"{CATALOG[cid]['label']} 超出 {target_role} 角色上限", 403)
    revokes = {str(c) for c in revoke}
    if revokes:
        revokes |= {c for c in dependents(revokes) if c in CATALOG}
    unknown = [c for c in revokes if c not in CATALOG]
    if unknown:
        raise CapabilityError("unknown_capability", "未知权限", 400)

    con = _connect(db_path)
    try:
        con.execute("BEGIN IMMEDIATE")
        defaults = defaults_for(target_role)
        if mode == "replace":
            keep = set(wanted)
            if keep:
                con.execute("DELETE FROM user_capabilities WHERE user_id=? AND capability NOT IN (%s)"
                            % ",".join("?" for _ in keep), (int(target_user_id), *keep))
            else:
                con.execute("DELETE FROM user_capabilities WHERE user_id=?", (int(target_user_id),))
            con.execute("DELETE FROM user_capability_denies WHERE user_id=?", (int(target_user_id),))
            for cid in defaults:
                if cid not in keep:
                    con.execute("INSERT INTO user_capability_denies(user_id, capability, updated_at)"
                                " VALUES(?,?,?)", (int(target_user_id), cid, ts))
        for cid in revokes:
            con.execute("DELETE FROM user_capabilities WHERE user_id=? AND capability=?",
                        (int(target_user_id), cid))
            con.execute("INSERT INTO user_capability_denies(user_id, capability, updated_at)"
                        " VALUES(?,?,?) ON CONFLICT(user_id, capability) DO UPDATE SET"
                        " updated_at=excluded.updated_at", (int(target_user_id), cid, ts))
        for cid, exp in wanted.items():
            con.execute("DELETE FROM user_capability_denies WHERE user_id=? AND capability=?",
                        (int(target_user_id), cid))
            con.execute(
                "INSERT INTO user_capabilities(user_id, capability, granted_by, granted_at,"
                " expires_at, updated_at) VALUES(?,?,?,?,?,?)"
                " ON CONFLICT(user_id, capability) DO UPDATE SET granted_by=excluded.granted_by,"
                " granted_at=excluded.granted_at, expires_at=excluded.expires_at,"
                " updated_at=excluded.updated_at",
                (int(target_user_id), cid, int(actor_user_id), ts, exp, ts))
        version = _bump(con, target_user_id)
        _audit(con, actor_user_id, target_user_id, "capability_changed", {
            "mode": mode, "grant": sorted(wanted), "revoke": sorted(revokes),
            "expires_at": expires_at, "version": version, "role": target_role,
        })
        con.commit()
    except CapabilityError:
        con.rollback()
        raise
    except sqlite3.Error as exc:
        con.rollback()
        raise CapabilityError("state_store_error", f"权限写入失败：{exc.__class__.__name__}", 503) from None
    finally:
        con.close()
    snap = user_snapshot(db_path, target_user_id, now=ts)
    snap["ok"] = True
    return snap


# ------------------------------------------------------------------ migration
def migrate_defaults(db_path: str, *, now: float | None = None) -> dict[str, Any]:
    """Idempotent, concurrency-safe migration for existing v1.2.0 users."""
    ts = _now(now)
    ensure_schema(db_path)
    con = _connect(db_path)
    try:
        con.execute("BEGIN IMMEDIATE")
        marker = con.execute("SELECT name FROM capability_migrations WHERE name=?",
                             (MIGRATION_NAME,)).fetchone()
        if marker:
            con.commit()
            return {"ok": True, "applied": False, "reason": "already_migrated"}
        users = con.execute("SELECT user_id, role, banned FROM user_roles").fetchall()
        migrated = 0
        for u in users:
            uid = int(u["user_id"])
            role = str(u["role"] or "")
            if role == ROLE_OWNER:
                continue
            grant_legacy = role == ROLE_ADMIN and int(u["banned"] or 0) == 0
            if not grant_legacy:
                grows = con.execute(
                    "SELECT role, grant_type, expires_at FROM role_grants"
                    " WHERE user_id=? AND revoked_at IS NULL AND role='ADMIN'", (uid,)).fetchall()
                for g in grows:
                    gt = str(g["grant_type"])
                    exp = g["expires_at"]
                    if gt == "permanent" or (gt == "temporary" and (exp is None or float(exp) > ts)):
                        grant_legacy = True
                        break
            if grant_legacy:
                for cid in LEGACY_ADMIN:
                    con.execute(
                        "INSERT OR IGNORE INTO user_capabilities(user_id, capability, granted_by,"
                        " granted_at, expires_at, updated_at) VALUES(?,?,?,?,?,?)",
                        (uid, cid, 0, ts, None, ts))
                migrated += 1
            con.execute(
                "INSERT INTO user_capability_state(user_id, version, updated_at) VALUES(?,1,?)"
                " ON CONFLICT(user_id) DO NOTHING", (uid, ts))
        con.execute("INSERT INTO capability_migrations(name, applied_at) VALUES(?,?)",
                    (MIGRATION_NAME, ts))
        con.commit()
        return {"ok": True, "applied": True, "users": len(users), "legacy_admin_grants": migrated}
    except sqlite3.Error as exc:
        con.rollback()
        raise CapabilityError("migration_failed", f"权限迁移失败：{exc.__class__.__name__}", 503) from None
    finally:
        con.close()


def has(caps: Iterable[str] | None, capability: str) -> bool:
    return capability in set(caps or ())


def require(caps: Iterable[str] | None, *capabilities: str) -> None:
    current = set(caps or ())
    missing = [c for c in capabilities if c not in current]
    if missing:
        raise CapabilityError("capability_required",
                              f"缺少功能权限：{', '.join(missing)}", 403)


def runbook_capability(runbook_id: str, read_only: bool, approval_required: bool) -> str:
    if runbook_id == "secure_backup":
        return "maintenance.backup"
    if runbook_id == "service_recovery":
        return "maintenance.execute"
    if read_only:
        return "maintenance.diagnose"
    return "maintenance.execute" if approval_required else "maintenance.diagnose"
