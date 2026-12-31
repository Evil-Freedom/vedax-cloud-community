#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP handlers for /api/agent/* — reuse the dashboard's session, CSRF and RBAC.

Authentication and CSRF are enforced by app.py before dispatch, exactly like
/api/maintenance/*. This module only enforces agent-specific role rules and
shapes responses.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any
import vedax_agent
from vedax_api_utils import json_reply as _json, query_params, read_json_body as _read_json, require_capability as _require_cap
import vedax_knowledge
import vedax_llm
import vedax_maintenance as vm

_RUNTIME_LOCK = threading.Lock()
_RUNTIMES: dict[str, vedax_agent.AgentRuntime] = {}
_STATUS_TTL = 8.0
_STATUS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_STATUS_LOCK = threading.Lock()


def _cached_status(rt: vedax_agent.AgentRuntime) -> dict[str, Any]:
    """Model catalog + knowledge counts are expensive and user-independent."""
    key = rt.db_path
    now = time.time()
    with _STATUS_LOCK:
        hit = _STATUS_CACHE.get(key)
        if hit and now - hit[0] <= _STATUS_TTL:
            return dict(hit[1])
    data = rt.status()
    with _STATUS_LOCK:
        _STATUS_CACHE[key] = (now, dict(data))
    return data


def runtime(*, state_db_path: str | None = None) -> vedax_agent.AgentRuntime:
    db_path = vedax_agent.agent_db_path()
    with _RUNTIME_LOCK:
        rt = _RUNTIMES.get(db_path)
        if rt is None:
            rt = vedax_agent.AgentRuntime(db_path=db_path, state_db_path=state_db_path)
            _RUNTIMES[db_path] = rt
        elif state_db_path and rt._state_db_path != state_db_path:
            rt._state_db_path = state_db_path
            rt._service = None
        return rt


def _is_owner(ctx: dict | None) -> bool:
    return bool(ctx) and vm.SCOPE_OWNER in set(ctx.get("scopes") or ())


_SSE_ACTIVE = (vedax_agent.RUN_QUEUED, vedax_agent.RUN_RUNNING)
_SSE_HEARTBEAT = 15.0
_SSE_MAX_SECONDS = 300.0


def sse_frame(payload: dict[str, Any], event: str | None = None) -> bytes:
    """Encode one Server-Sent Event frame (UTF-8, no JSON whitespace)."""
    head = f"event: {event}\n" if event else ""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return (head + f"data: {body}\n\n").encode("utf-8")


def stream_run_events(handler, ctx: dict | None, rt, run_id: str, since: int = 0) -> bool:
    """Stream a run's stored events as SSE until it reaches a terminal state.

    Read-only: reuses AgentRuntime.get_run (which re-checks ownership) and
    never mutates the run. Falls back to clients polling when unavailable.
    """
    seq = max(0, int(since or 0))
    first = rt.get_run(ctx, run_id, since=seq)
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
    handler.send_header("Cache-Control", "no-cache, no-transform")
    handler.send_header("X-Accel-Buffering", "no")
    handler.send_header("Connection", "close")
    handler.end_headers()
    deadline = time.time() + _SSE_MAX_SECONDS
    heartbeat = time.time()
    data = first
    try:
        while True:
            for ev in data.get("events") or []:
                seq = max(seq, int(ev.get("seq") or 0))
                handler.wfile.write(sse_frame(ev))
            status = str(data.get("status") or "")
            if status not in _SSE_ACTIVE:
                handler.wfile.write(sse_frame({
                    "status": status,
                    "content": data.get("content") or "",
                    "error_code": data.get("error_code") or "",
                }, event="done"))
                handler.wfile.flush()
                break
            now = time.time()
            if now >= deadline:
                handler.wfile.write(sse_frame({"status": status, "timeout": True},
                                              event="done"))
                handler.wfile.flush()
                break
            if now - heartbeat >= _SSE_HEARTBEAT:
                handler.wfile.write(b": ping\n\n")
                heartbeat = now
            handler.wfile.flush()
            time.sleep(0.35)
            data = rt.get_run(ctx, run_id, since=seq)
    except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
        pass
    except Exception:  # noqa: BLE001 — headers already sent; client falls back to polling
        pass
    return True


def handle_get(handler, path: str, ctx: dict | None, rt: vedax_agent.AgentRuntime) -> bool:
    if not path.startswith("/api/agent"):
        return False
    try:
        if not _require_cap(handler, ctx, "agent.chat"):
            return True
        if path == "/api/agent/knowledge":
            if not _require_cap(handler, ctx, "agent.knowledge.read"):
                return True
        if path == "/api/agent/status":
            _json(handler, 200, _cached_status(rt))
            return True
        if path == "/api/agent/models":
            names, reason = vedax_llm.provider_for_tools(required=True)
            _json(handler, 200, {"ok": True, "models": vedax_llm.model_catalog(),
                                 "tool_capable": names, "route_reason": reason,
                                 "selected": names[0] if names else ""})
            return True
        if path == "/api/agent/usage":
            _json(handler, 200, {"ok": True, **rt.usage_summary(ctx)})
            return True
        if path == "/api/agent/sessions":
            qs = query_params(handler)
            limit = int((qs.get("limit") or ["20"])[0])
            _json(handler, 200, {"ok": True, "sessions": rt.list_sessions(ctx, limit)})
            return True
        if path.startswith("/api/agent/sessions/"):
            sid = path[len("/api/agent/sessions/"):].split("/", 1)[0]
            qs = query_params(handler)
            limit = int((qs.get("limit") or ["40"])[0])
            _json(handler, 200, {"ok": True, **rt.session_transcript(ctx, sid, limit=limit)})
            return True
        if path.startswith("/api/agent/runs/") and path.endswith("/stream"):
            run_id = path[len("/api/agent/runs/"):-len("/stream")].strip("/")
            qs = query_params(handler)
            since = int((qs.get("since") or ["0"])[0])
            return stream_run_events(handler, ctx, rt, run_id, since)
        if path.startswith("/api/agent/runs/"):
            run_id = path[len("/api/agent/runs/"):].split("/", 1)[0]
            qs = query_params(handler)
            since = int((qs.get("since") or ["0"])[0])
            _json(handler, 200, {"ok": True, **rt.get_run(ctx, run_id, since=since)})
            return True
        if path == "/api/agent/knowledge":
            stats = rt.knowledge.stats()
            static = {"sources": list(vedax_knowledge.DEFAULT_SOURCES),
                      "count": len(vedax_knowledge.DEFAULT_SOURCES)}
            _json(handler, 200, {"ok": True, **stats, **static})
            return True
        _json(handler, 404, {"ok": False, "error": "not found"})
        return True
    except vedax_agent.AgentError as exc:
        _json(handler, exc.http_status, {"ok": False, "code": exc.code, "error": exc.message})
        return True
    except Exception as exc:  # noqa: BLE001
        _json(handler, 503, {"ok": False, "code": "agent_unavailable",
                             "error": vedax_llm.redact(type(exc).__name__, 80)})
        return True


def handle_post(handler, path: str, ctx: dict | None, rt: vedax_agent.AgentRuntime) -> bool:
    if not path.startswith("/api/agent"):
        return False
    try:
        if not _require_cap(handler, ctx, "agent.chat"):
            return True
        if path == "/api/agent/chat":
            payload = _read_json(handler, 16384)
            run = rt.start(
                ctx,
                str(payload.get("message") or ""),
                session_id=(str(payload.get("session_id")) if payload.get("session_id") else None),
                model=(str(payload.get("model")) if payload.get("model") else None),
                mode=str(payload.get("mode") or "readonly"),
            )
            _json(handler, 200, {"ok": True, "run": run})
            return True
        if path.startswith("/api/agent/runs/") and path.endswith("/cancel"):
            run_id = path[len("/api/agent/runs/"):-len("/cancel")].strip("/")
            _json(handler, 200, {"ok": True, **rt.cancel(ctx, run_id)})
            return True
        if path == "/api/agent/knowledge/reindex":
            if not _require_cap(handler, ctx, "agent.knowledge.read"):
                return True
            if not _is_owner(ctx):
                _json(handler, 403, {"ok": False, "code": "owner_required",
                                     "error": "仅 OWNER 可重建知识库索引"})
                return True
            base = os.path.dirname(os.path.abspath(__file__))
            result = rt.knowledge.ingest_sources(base)
            _json(handler, 200, {"ok": True, **result})
            return True
        _json(handler, 404, {"ok": False, "error": "not found"})
        return True
    except ValueError:
        _json(handler, 400, {"ok": False, "code": "bad_request", "error": "请求体非法或过大"})
        return True
    except vedax_agent.AgentError as exc:
        _json(handler, exc.http_status, {"ok": False, "code": exc.code, "error": exc.message})
        return True
    except Exception as exc:  # noqa: BLE001
        _json(handler, 503, {"ok": False, "code": "agent_unavailable",
                             "error": vedax_llm.redact(type(exc).__name__, 80)})
        return True
