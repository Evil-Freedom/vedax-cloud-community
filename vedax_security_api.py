"""Security report API. Agent uploads never authorize browser access or command execution."""
import math
import time

import vedax_security as sec
from vedax_api_utils import json_reply as _json, query_params, require_capability
from community_identity import Denied


def receive(handler):
    if handler.single("Cookie") or handler.single("Origin"):
        raise Denied(403, "agent_only", "不接受浏览器会话")
    host = handler.single("X-Vedax-Host")
    auth = handler.single("Authorization")
    if not auth.startswith("Bearer ") or not sec.authenticate_agent(host, auth[7:]):
        raise Denied(401, "agent_auth_failed", "报告身份验证失败")
    body = handler.payload(limit=sec.MAX_REPORT_BYTES)
    at = body.get("scanned_at_ts")
    if (type(body.get("schema")) is not int or body["schema"] != 1
            or body.get("host_id") != host or type(body.get("scan_ok")) is not bool
            or type(at) not in (float, int) or not math.isfinite(at) or abs(time.time()-at) > 300
            or not isinstance(body.get("findings"), list) or len(body["findings"]) > sec.MAX_FINDINGS
            or any(not isinstance(item, dict) or not (item.get("check") or item.get("package"))
                   or any(type(item[k]) is not bool for k in ("affected","fix_available","requires_reboot") if k in item)
                   for item in body["findings"])):
        raise Denied(400, "bad_report", "报告不符合约定")
    result = sec.ingest_report(host, body)
    if not result.get("ok"):
        reason = result.get("error", "invalid_report")
        status = 409 if reason == "stale_report" else 503 if reason == "store_unavailable" else 400
        raise Denied(status, reason, "报告未入库")
    return {"ok": True, "findings": result["findings"], "score": result["score"]}


def _host_from_qs(handler):
    return (query_params(handler).get("host") or query_params(handler).get("host_id") or [""])[0]


def handle_get(handler, path: str, ctx: dict) -> bool:
    if not path.startswith("/api/security"):
        return False
    if not require_capability(handler, ctx, "security.read"):
        return True
    try:
        if path in ("/api/security/overview", "/api/security/hosts"):
            _json(handler, 200, sec.overview())
            return True
        if path == "/api/security/host":
            host = _host_from_qs(handler)
            result = sec.get_host(host)
            _json(handler, 200 if result.get("ok") else 404, result)
            return True
        if path in ("/api/security/remediations", "/api/security/history"):
            result = sec.list_remediations(_host_from_qs(handler) or None)
            _json(handler, 200, result)
            return True
        if path == "/api/security/notifications":
            _json(handler, 200, {"ok": True, "notifications": sec.notifications()})
            return True
        if path == "/api/security/findings":
            host = _host_from_qs(handler)
            result = sec.get_host(host)
            if not result.get("ok"):
                _json(handler, 404, result)
                return True
            _json(handler, 200, {"ok": True, "host_id": host,
                                 "findings": result.get("findings") or []})
            return True
    except sec.SecurityError:
        _json(handler, 503, {"ok": False, "error": "security_unavailable"})
        return True
    return False
