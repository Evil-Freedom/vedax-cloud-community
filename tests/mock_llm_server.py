#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic OpenAI-compatible mock server for agent tests.

Implements POST /v1/chat/completions with optional SSE streaming, tool calls and
usage. No network egress, no credentials. Never used outside tests.
"""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class _Handler(BaseHTTPRequestHandler):
    server_version = "mock-llm/1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # silence
        return

    def _send_json(self, code: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parent: "MockLLMServer" = self.server.mock  # type: ignore[attr-defined]
        size = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(size) if size else b"{}"
        try:
            payload = json.loads(raw)
        except ValueError:
            self._send_json(400, {"error": {"message": "bad json"}})
            return
        parent.requests.append(payload)
        if parent.error_status:
            self._send_json(parent.error_status, {"error": {"message": parent.error_body}})
            return
        item = parent.next_item(payload)
        if item.get("delay"):
            time.sleep(float(item["delay"]))
        if item.get("status"):
            self._send_json(int(item["status"]), {"error": {"message": item.get("error", "err")}})
            return
        model = payload.get("model") or "mock-ops"
        if payload.get("stream"):
            self._send_stream(model, item)
            return
        self._send_json(200, parent.completion(model, item))

    def _send_stream(self, model: str, item: dict) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        base = {"id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": int(time.time()), "model": model}
        for piece in _chunk_text(item.get("content") or ""):
            if item.get("chunk_delay"):
                time.sleep(float(item["chunk_delay"]))
            delta = {"role": "assistant", "content": piece}
            self.wfile.write(("data: " + json.dumps({"choices": [{"index": 0, "delta": delta, "finish_reason": None}], **base}) + "\n\n").encode())
            self.wfile.flush()
        for i, tc in enumerate(item.get("tool_calls") or []):
            delta = {"tool_calls": [{"index": i, "id": tc.get("id"), "type": "function",
                                     "function": {"name": tc["function"]["name"],
                                                  "arguments": tc["function"].get("arguments") or "{}"}}]}
            self.wfile.write(("data: " + json.dumps({"choices": [{"index": 0, "delta": delta, "finish_reason": None}], **base}) + "\n\n").encode())
            self.wfile.flush()
        finish = {"choices": [{"index": 0, "delta": {}, "finish_reason": item.get("finish_reason") or "stop"}], **base}
        if item.get("usage"):
            finish["usage"] = item["usage"]
        self.wfile.write(("data: " + json.dumps(finish) + "\n\n").encode())
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


def _chunk_text(text: str, size: int = 12) -> list[str]:
    return [text[i:i + size] for i in range(0, len(text), size)] or [""]


class MockLLMServer:
    def __init__(self, *, script: list[dict] | None = None, port: int = 0):
        self.script: list[dict] = list(script or [])
        self.requests: list[dict] = []
        self.error_status = 0
        self.error_body = ""
        self._lock = threading.Lock()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self.httpd.mock = self  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    # ---- lifecycle
    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}/v1/chat/completions"

    def start(self) -> "MockLLMServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    # ---- behavior
    def next_item(self, payload: dict) -> dict:
        with self._lock:
            if self.script:
                return self.script.pop(0)
        return self.default_item(payload)

    def default_item(self, payload: dict) -> dict:
        messages = payload.get("messages") or []
        last = messages[-1] if messages else {}
        if last.get("role") == "tool":
            return {"content": f"工具结果已获取：{str(last.get('content'))[:160]}",
                    "finish_reason": "stop",
                    "usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150}}
        user = ""
        for msg in reversed(messages):
            if msg.get("role") == "user":
                user = str(msg.get("content") or "")
                break
        # Ignore injected knowledge context when deciding scripted tool calls.
        user = user.split("<project_knowledge")[0]
        tools = payload.get("tools") or []
        names = [((t.get("function") or {}).get("name")) for t in tools]
        if ("备份" in user or "backup" in user.lower()) and "create_backup" in names:
            return {
                "content": "",
                "tool_calls": [{"id": "call_mock_backup", "type": "function",
                                "function": {"name": "create_backup", "arguments": "{}"}}],
                "finish_reason": "tool_calls",
                "usage": {"prompt_tokens": 90, "completion_tokens": 14, "total_tokens": 104},
            }
        wants_tool = "健康" in user or "检查" in user or "health" in user.lower()
        if wants_tool and "get_system_health" in names:
            return {
                "content": "",
                "tool_calls": [{"id": "call_mock_1", "type": "function",
                                "function": {"name": "get_system_health", "arguments": "{}"}}],
                "finish_reason": "tool_calls",
                "usage": {"prompt_tokens": 80, "completion_tokens": 12, "total_tokens": 92},
            }
        return {"content": "好的，已按只读方式检查。",
                "finish_reason": "stop",
                "usage": {"prompt_tokens": 60, "completion_tokens": 10, "total_tokens": 70}}

    @staticmethod
    def completion(model: str, item: dict) -> dict:
        message: dict[str, Any] = {
            "role": "assistant",
            "content": item.get("content") or "",
        }
        if item.get("tool_calls"):
            message["tool_calls"] = item["tool_calls"]
        choice = {"index": 0, "message": message,
                  "finish_reason": item.get("finish_reason") or "stop"}
        out = {"id": "chatcmpl-mock", "object": "chat.completion",
               "created": int(time.time()), "model": model, "choices": [choice]}
        if item.get("usage"):
            out["usage"] = item["usage"]
        return out
