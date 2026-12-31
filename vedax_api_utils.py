#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared request/response helpers for the VedaX JSON API modules."""
from __future__ import annotations

import json
import threading
from typing import Any
from urllib.parse import parse_qs, urlsplit

import vedax_notify


def json_reply(handler, code: int, data: dict[str, Any]) -> None:
    handler._json(code, data)


def read_json_body(handler, limit: int = 65536) -> dict:
    try:
        size = int(handler.headers.get("Content-Length") or 0)
    except ValueError:
        size = 0
    if size <= 0 or size > limit:
        raise ValueError("bad body size")
    data = json.loads(handler.rfile.read(size).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("body must be object")
    return data


def query_params(handler) -> dict[str, list[str]]:
    return parse_qs(urlsplit(handler.path).query)


def require_capability(handler, ctx: dict | None, capability: str) -> bool:
    have = set((ctx or {}).get("capabilities") or ())
    if capability not in have:
        json_reply(handler, 403, {
            "ok": False,
            "code": "capability_required",
            "error": f"缺少功能权限：{capability}",
            "missing": [capability],
            "capabilities_version": int((ctx or {}).get("capabilities_version") or 0),
        })
        return False
    return True


def notify_async(kind: str, subject: str, body: str, host_id: str = "") -> None:
    def run():
        try:
            vedax_notify.notify_event(kind, subject, body, host_id)
        except Exception:  # noqa: BLE001
            pass
    threading.Thread(target=run, name="vedax-notify", daemon=True).start()
