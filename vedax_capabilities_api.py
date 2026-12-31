#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP handlers for v1.2.1 capability management.

All routes are OWNER-only (`roles.manage`). Authentication, CSRF and live role
checks are enforced by app.py before dispatch.
"""
from __future__ import annotations

import json

from vedax_api_utils import json_reply as _json, query_params, read_json_body as _body, require_capability as _require
import vedax_capabilities as caps
from vedax_sqlite import open_sqlite


def _target(qs: dict[str, list[str]]) -> int:
    try:
        return int((qs.get("target_user_id") or ["0"])[0])
    except (TypeError, ValueError):
        return 0


def handle_get(handler, path: str, ctx: dict | None, db_path: str) -> bool:
    if not path.startswith("/api/admin/features"):
        return False
    try:
        if path == "/api/admin/features":
            if not _require(handler, ctx, "roles.manage"):
                return True
            qs = query_params(handler)
            uid = _target(qs)
            if uid <= 0:
                _json(handler, 400, {"ok": False, "code": "invalid_target", "error": "缺少 target_user_id"})
                return True
            snap = caps.user_snapshot(db_path, uid)
            snap["ok"] = True
            snap["presets"] = caps.PRESETS
            _json(handler, 200, snap)
            return True
        if path == "/api/admin/features/audit":
            if not _require(handler, ctx, "users.read"):
                return True
            qs = query_params(handler)
            uid = _target(qs)
            limit = max(1, min(int((qs.get("limit") or ["20"])[0]), 100))
            con = open_sqlite(db_path, timeout=10, busy_timeout_ms=None, wal=False)
            try:
                if uid > 0:
                    rows = con.execute(
                        "SELECT * FROM role_audit_log WHERE target_user_id=?"
                        " AND event_type LIKE 'capability%' ORDER BY ts DESC LIMIT ?",
                        (uid, limit)).fetchall()
                else:
                    rows = con.execute(
                        "SELECT * FROM role_audit_log WHERE event_type LIKE 'capability%'"
                        " ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
            finally:
                con.close()
            out = []
            for r in rows:
                detail = r["detail_json"] or "{}"
                try:
                    detail = json.loads(detail)
                except ValueError:
                    detail = {}
                out.append({"audit_id": r["audit_id"], "ts": r["ts"],
                            "actor_user_id": r["actor_user_id"],
                            "target_user_id": r["target_user_id"],
                            "event_type": r["event_type"], "detail": detail})
            _json(handler, 200, {"ok": True, "audit": out})
            return True
        _json(handler, 404, {"ok": False, "error": "not found"})
        return True
    except caps.CapabilityError as exc:
        _json(handler, exc.http_status, {"ok": False, "code": exc.code, "error": exc.message})
        return True
    except Exception as exc:  # noqa: BLE001
        _json(handler, 503, {"ok": False, "code": "capability_store_unavailable",
                             "error": type(exc).__name__})
        return True


def handle_post(handler, path: str, ctx: dict | None, db_path: str) -> bool:
    if path != "/api/admin/features":
        return False
    try:
        if not _require(handler, ctx, "roles.manage"):
            return True
        payload = _body(handler, 16384)
        try:
            target = int(payload.get("target_user_id") or 0)
        except (TypeError, ValueError):
            target = 0
        if target <= 0:
            _json(handler, 400, {"ok": False, "code": "invalid_target", "error": "缺少 target_user_id"})
            return True
        grant = payload.get("grant") or []
        revoke = payload.get("revoke") or []
        if not isinstance(grant, list) or not isinstance(revoke, list):
            _json(handler, 400, {"ok": False, "code": "bad_request", "error": "grant/revoke 必须是数组"})
            return True
        expires_at = payload.get("expires_at")
        try:
            expires_at = float(expires_at) if expires_at not in (None, "", 0) else None
        except (TypeError, ValueError):
            _json(handler, 400, {"ok": False, "code": "bad_expiry", "error": "expires_at 非法"})
            return True
        mode = "replace" if str(payload.get("mode") or "") == "replace" else "patch"
        result = caps.apply_changes(
            db_path,
            actor_user_id=int((ctx or {}).get("user_id") or 0),
            actor_role=str((ctx or {}).get("role") or ""),
            target_user_id=target,
            grant=grant,
            revoke=revoke,
            expires_at=expires_at,
            mode=mode,
        )
        result["presets"] = caps.PRESETS
        _json(handler, 200, result)
        return True
    except ValueError:
        _json(handler, 400, {"ok": False, "code": "bad_request", "error": "请求体非法或过大"})
        return True
    except caps.CapabilityError as exc:
        _json(handler, exc.http_status, {"ok": False, "code": exc.code, "error": exc.message})
        return True
    except Exception as exc:  # noqa: BLE001
        _json(handler, 503, {"ok": False, "code": "capability_store_unavailable",
                             "error": type(exc).__name__})
        return True
