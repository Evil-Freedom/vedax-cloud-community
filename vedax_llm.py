#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VedaX unified LLM adapter.

The operator explicitly supplies providers and usage limits.
The adapter supports OpenAI-compatible chat completions with
tool calls, tool_call_id round-trips, streaming and usage accounting.

Rules:
  * No external router discovery or fallback outside configured providers.
  * Only the configured provider receives its key. The catalog omits keys.
  * A provider is only offered to the agent when its tool-calling capability is
    configured/verified. Unknown capability means "not available for tools".
  * Destinations listed in VEDAX_LLM_BLOCKED_HOSTS are refused before any call.
  * Failures are classified; errors are redacted before leaving this module.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable

# ------------------------------------------------------------------ config
DEFAULT_BLOCKED_HOSTS = ""
DEFAULT_TIMEOUT = float(os.environ.get("VEDAX_LLM_TIMEOUT_SEC", "90"))
DEFAULT_MAX_TOKENS = int(os.environ.get("VEDAX_LLM_MAX_TOKENS", "1200"))
STATE_PATH = ""

# Tools/streaming defaults for providers whose APIs are documented as compatible.
KNOWN_CAPS = {
    "deepseek": {"tools": True, "stream": True, "json": True},
    "longcat": {"tools": False, "stream": True, "json": False},
}

SECRET_PATTERNS = (
    re.compile(r"\d{6,}:[A-Za-z0-9_-]{20,}"),                 # telegram bot token
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"(?i)(api[_-]?key|token|secret|authorization)\s*[=:]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{12,}"),
)

_LOCK = threading.Lock()
_RUNTIME: dict[str, dict[str, Any]] = {}
_ENV_CACHE: tuple[Any, dict[str, dict[str, Any]] | None] | None = None


def redact(value: Any, limit: int = 400) -> str:
    text = value if isinstance(value, str) else str(value or "")
    for pat in SECRET_PATTERNS:
        text = pat.sub("[REDACTED]", text)
    return text[:limit]


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    ascii_chars = sum(1 for ch in text if ord(ch) < 128)
    wide_chars = len(text) - ascii_chars
    return max(1, int(ascii_chars / 4 + wide_chars * 1.1))


def _truthy(value: str | None) -> bool | None:
    if value is None or str(value).strip() == "":
        return None
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def blocked_hosts() -> list[str]:
    raw = os.environ.get("VEDAX_LLM_BLOCKED_HOSTS", DEFAULT_BLOCKED_HOSTS)
    return [x.strip().lower() for x in raw.split(",") if x.strip()]


def _host_blocked(url: str) -> str:
    low = (url or "").lower()
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        host = ""
    for token in blocked_hosts():
        if token and (token in low or token == host):
            return token
    return ""


def _env_providers() -> dict[str, dict[str, Any]] | None:
    global _ENV_CACHE
    raw = (os.environ.get("VEDAX_LLM_PROVIDERS") or "").strip()
    if not raw:
        return None
    tool_overrides = tuple(sorted(
        (k, v) for k, v in os.environ.items() if k.startswith("VEDAX_LLM_TOOLS_")
    ))
    cache_key = (raw, tool_overrides)
    with _LOCK:
        cached = _ENV_CACHE
        if cached is not None and cached[0] == cache_key:
            return cached[1]
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if isinstance(data, list):
        data = {str(item.get("name") or f"p{i}"): item for i, item in enumerate(data)}
    if not isinstance(data, dict):
        return None
    providers: dict[str, dict[str, Any]] = {}
    for name, cfg in data.items():
        if not isinstance(cfg, dict):
            continue
        providers[str(name)] = _normalize_provider(str(name), cfg, source="env")
    parsed = providers or None
    with _LOCK:
        _ENV_CACHE = (cache_key, parsed)
    return parsed


def _normalize_provider(name: str, cfg: dict[str, Any], *, source: str) -> dict[str, Any]:
    known = KNOWN_CAPS.get(name.lower(), {})
    tools = cfg.get("tools")
    if tools is None:
        tools = _truthy(os.environ.get(f"VEDAX_LLM_TOOLS_{name.upper().replace('-', '_')}"))
    if tools is None:
        tools = known.get("tools", False)
    stream = cfg.get("stream")
    if stream is None:
        stream = known.get("stream", False)
    json_out = cfg.get("json")
    if json_out is None:
        json_out = known.get("json", False)
    tools_verified = bool(cfg.get("tools_verified", tools is True and source == "env"))
    return {
        "name": name,
        "url": str(cfg.get("url") or ""),
        "key": str(cfg.get("key") or ""),
        "model": str(cfg.get("model") or name),
        "tools": bool(tools),
        "tools_verified": tools_verified,
        "stream": bool(stream),
        "json": bool(json_out),
        "context": int(cfg.get("context") or 0),
        "max_output": int(cfg.get("max_output") or 0),
        "priority": int(cfg.get("priority") or 50),
        "cost_per_1k_in": float(cfg.get("cost_per_1k_in") or 0),
        "cost_per_1k_out": float(cfg.get("cost_per_1k_out") or 0),
        "source": source,
        "header_auth": str(cfg.get("header_auth") or "bearer"),
        "extra_headers": dict(cfg.get("extra_headers") or {}),
        "extra": dict(cfg.get("extra") or {}),
        "error": "",
    }


def providers() -> dict[str, dict[str, Any]]:
    """Use only the providers configured for this instance."""
    known = _env_providers()
    if known is None:
        known = {}
    out: dict[str, dict[str, Any]] = {}
    for name, cfg in known.items():
        item = dict(cfg)
        item["extra_headers"] = dict(cfg.get("extra_headers") or {})
        item["extra"] = dict(cfg.get("extra") or {})
        block = _host_blocked(item["url"])
        if block:
            item["error"] = f"blocked_destination:{block}"
            item["url"] = ""
        item["available"] = bool(item["url"] and item["key"] and not item["error"])
        rt = _RUNTIME.get(name) or {}
        item["last_error"] = rt.get("last_error", "")
        item["last_ok_at"] = rt.get("last_ok_at")
        item["last_latency_ms"] = rt.get("last_latency_ms")
        out[name] = item
    return out


def _route_with_table(table: dict[str, dict[str, Any]]) -> tuple[list[str], str]:
    usable = [p for p in table.values() if p["available"]]
    primary = ""
    reason = ""
    if not usable:
        return [], reason or "没有可用的模型 Provider"
    order = sorted(usable, key=lambda p: (p["name"] != primary, p["priority"], p["name"]))
    if not primary:
        reason = reason or f"按优先级选择 {order[0]['name']}"
    return [p["name"] for p in order], reason


def _select_providers(
    *,
    require_tools: bool = False,
    providers_allow: list[str] | None = None,
) -> tuple[list[str], str, dict[str, dict[str, Any]]]:
    """Single-pass provider table resolution + routing + tool/allow filtering."""
    table = providers()
    names, reason = _route_with_table(table)
    if require_tools:
        capable = [n for n in names if table[n]["tools"]]
        if not capable:
            return [], (
                "没有已验证支持 Tool Calling 的模型。"
                f"路由={reason or '无'}；"
                "请在服务端为 Provider 配置 VEDAX_LLM_TOOLS_<NAME>=1 并完成验收。"
            ), table
        names = capable
    if providers_allow:
        names = [n for n in names if n in providers_allow]
    return names, reason, table


def route_reason() -> tuple[list[str], str]:
    """Ordered candidate provider names + human-readable reason."""
    return _route_with_table(providers())


def provider_for_tools(required: bool = True) -> tuple[list[str], str]:
    """Candidates that may be used for a tool-calling agent turn."""
    names, reason, _ = _select_providers(require_tools=required)
    return names, reason


def model_catalog() -> list[dict[str, Any]]:
    """Sanitized model list for the Android settings/agent UI."""
    table = providers()
    out = []
    for name in sorted(table, key=lambda n: (table[n]["priority"], n)):
        p = table[name]
        out.append({
            "provider": name,
            "model": p["model"],
            "source": p["source"],
            "available": p["available"],
            "capabilities": {
                "chat": True,
                "tools": p["tools"],
                "tools_verified": p["tools_verified"],
                "stream": p["stream"],
                "json": p["json"],
            },
            "context": p["context"],
            "max_output": p["max_output"],
            "cost_per_1k_in": p["cost_per_1k_in"],
            "cost_per_1k_out": p["cost_per_1k_out"],
            "last_error": p["last_error"],
            "last_ok_at": p["last_ok_at"],
            "last_latency_ms": p["last_latency_ms"],
            "error": p["error"],
        })
    return out


# ------------------------------------------------------------------ HTTP
class ProviderError(RuntimeError):
    def __init__(self, code: str, message: str, *, retryable: bool = False, status: int = 0):
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.status = status


def _http_error(code: int, body: str) -> ProviderError:
    text = redact(body, 300)
    if code in (401, 403):
        return ProviderError("auth", f"认证失败 HTTP {code}", status=code)
    if code == 404:
        return ProviderError("not_found", f"端点不存在 HTTP {code} {text}", status=code)
    if code == 429:
        return ProviderError("rate_limit", f"限流 HTTP 429 {text}", retryable=True, status=code)
    if code >= 500:
        return ProviderError("server", f"服务端错误 HTTP {code} {text}", retryable=True, status=code)
    return ProviderError("request", f"请求被拒绝 HTTP {code} {text}", status=code)


def _request(url: str, key: str, payload: dict, timeout: float, headers: dict[str, str]):
    from community_transport import open_request
    if os.environ.get("VC_ENABLE_AI") != "1" or _host_blocked(url):
        raise ProviderError("disabled", "模型外呼未获授权", retryable=False)
    req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if key:
        req_headers["Authorization"] = f"Bearer {key}"
    req_headers.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=req_headers)
    try:
        return open_request(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise _http_error(exc.code, "") from exc
    except urllib.error.URLError as exc:
        reason = str(getattr(exc, "reason", exc))
        low = reason.lower()
        if "timed out" in low or "timeout" in low:
            raise ProviderError("timeout", "模型请求超时", retryable=True) from exc
        if "refused" in low or "unreachable" in low or "name or service" in low:
            raise ProviderError("connection", f"无法连接模型服务：{redact(reason, 120)}", retryable=True) from exc
        raise ProviderError("connection", f"连接失败：{redact(reason, 120)}", retryable=True) from exc
    except TimeoutError as exc:
        raise ProviderError("timeout", "模型请求超时", retryable=True) from exc


def _record(name: str, *, ok: bool, latency_ms: int | None = None, error: str = "") -> None:
    with _LOCK:
        rt = _RUNTIME.setdefault(name, {})
        if ok:
            rt["last_ok_at"] = time.time()
            rt["last_latency_ms"] = latency_ms
            rt["last_error"] = ""
        else:
            rt["last_error"] = redact(error, 160)
    if STATE_PATH:
        try:
            tmp = STATE_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"providers": _RUNTIME}, fh, ensure_ascii=False)
            os.replace(tmp, STATE_PATH)
        except OSError:
            pass


def normalize_usage(
    raw: Any,
    *,
    prompt_text: str | Callable[[], str],
    completion_text: str | Callable[[], str],
) -> dict[str, Any]:
    if isinstance(raw, dict):
        inn = raw.get("prompt_tokens") or raw.get("input_tokens")
        out = raw.get("completion_tokens") or raw.get("output_tokens")
        total = raw.get("total_tokens")
        if isinstance(inn, int) and isinstance(out, int):
            return {
                "input_tokens": inn,
                "output_tokens": out,
                "total_tokens": int(total) if isinstance(total, int) else inn + out,
                "source": "provider",
            }
    pt = prompt_text() if callable(prompt_text) else prompt_text
    ct = completion_text() if callable(completion_text) else completion_text
    inn = estimate_tokens(pt)
    out = estimate_tokens(ct)
    return {"input_tokens": inn, "output_tokens": out, "total_tokens": inn + out,
            "source": "estimated"}


def _cost(provider: dict[str, Any], usage: dict[str, Any]) -> dict[str, Any]:
    pin = float(provider.get("cost_per_1k_in") or 0)
    pout = float(provider.get("cost_per_1k_out") or 0)
    if pin <= 0 and pout <= 0:
        return {"usd": None, "source": "unconfigured"}
    usd = usage["input_tokens"] / 1000.0 * pin + usage["output_tokens"] / 1000.0 * pout
    return {"usd": round(usd, 6), "source": "estimate"}


def _prompt_text(messages: Iterable[dict]) -> str:
    parts = []
    for m in messages:
        content = m.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            parts.extend(str(c.get("text", "")) for c in content if isinstance(c, dict))
    return "\n".join(parts)


def _payload(provider: dict[str, Any], messages: list[dict], *, tools, tool_choice,
             max_tokens: int, temperature: float, stream: bool, response_format) -> dict:
    payload: dict[str, Any] = {
        "model": provider["model"],
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens or DEFAULT_MAX_TOKENS,
        "stream": bool(stream),
    }
    if tools and provider["tools"]:
        payload["tools"] = tools
        if tool_choice:
            payload["tool_choice"] = tool_choice
    if response_format and provider["json"]:
        payload["response_format"] = response_format
    if provider.get("extra") and isinstance(provider["extra"], dict):
        payload.update(provider["extra"])
    return payload


def _extract_tool_calls(raw_calls: Any) -> list[dict]:
    calls: list[dict] = []
    for item in raw_calls or []:
        if not isinstance(item, dict):
            continue
        fn = item.get("function") or {}
        calls.append({
            "id": str(item.get("id") or ""),
            "type": "function",
            "function": {
                "name": str(fn.get("name") or ""),
                "arguments": fn.get("arguments") if isinstance(fn.get("arguments"), str)
                else json.dumps(fn.get("arguments") or {}, ensure_ascii=False),
            },
        })
    return calls


def chat(
    messages: list[dict],
    *,
    tools: list[dict] | None = None,
    tool_choice: Any = None,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    temperature: float = 0.2,
    timeout: float = DEFAULT_TIMEOUT,
    require_tools: bool | None = None,
    response_format: Any = None,
    providers_allow: list[str] | None = None,
) -> dict[str, Any]:
    """One routed chat completion. Returns a normalized dict, never raises."""
    need_tools = bool(tools) if require_tools is None else bool(require_tools)
    names, reason, table = _select_providers(require_tools=need_tools, providers_allow=providers_allow)
    if not names:
        return {"ok": False, "error": reason, "error_class": "no_provider", "backend": "",
                "primary": "", "fallback": False, "tool_calls": [], "content": "",
                "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "source": "none"},
                "cost": {"usd": None, "source": "none"}}
    primary = names[0]
    last: dict[str, Any] | None = None
    for name in names:
        p = table[name]
        started = time.monotonic()
        payload = _payload(p, messages, tools=tools, tool_choice=tool_choice,
                           max_tokens=max_tokens, temperature=temperature, stream=False,
                           response_format=response_format)
        try:
            with _request(p["url"], p["key"], payload, timeout, p["extra_headers"]) as resp:
                wire = resp.read(4 * 1024 * 1024 + 1)
                if len(wire) > 4 * 1024 * 1024:
                    raise ProviderError("size", "响应超过上限", retryable=False)
                body = wire.decode("utf-8", "replace")
            data = json.loads(body)
            choices = data.get("choices") or []
            if not choices:
                raise ProviderError("protocol", "响应缺少 choices")
            msg = choices[0].get("message") or {}
            content = msg.get("content") or ""
            calls = _extract_tool_calls(msg.get("tool_calls"))
            usage = normalize_usage(
                data.get("usage"),
                prompt_text=lambda: _prompt_text(messages),
                completion_text=content if isinstance(content, str) else "",
            )
            latency = int((time.monotonic() - started) * 1000)
            _record(name, ok=True, latency_ms=latency)
            return {
                "ok": True,
                "backend": name,
                "primary": primary,
                "fallback": name != primary,
                "reason": reason,
                "model": p["model"],
                "content": content if isinstance(content, str) else "",
                "tool_calls": calls,
                "finish_reason": choices[0].get("finish_reason") or "",
                "usage": usage,
                "cost": _cost(p, usage),
                "latency_ms": latency,
                "error": "",
                "error_class": "",
            }
        except ProviderError as exc:
            latency = int((time.monotonic() - started) * 1000)
            _record(name, ok=False, latency_ms=latency, error=f"{exc.code}: {exc}")
            last = {"ok": False, "backend": name, "primary": primary, "fallback": name != primary,
                    "reason": reason, "content": "", "tool_calls": [],
                    "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "source": "none"},
                    "cost": {"usd": None, "source": "none"}, "latency_ms": latency,
                    "error": redact(str(exc), 300), "error_class": exc.code}
        except (ValueError, TypeError, KeyError) as exc:
            _record(name, ok=False, error=f"protocol: {exc}")
            last = {"ok": False, "backend": name, "primary": primary, "fallback": name != primary,
                    "reason": reason, "content": "", "tool_calls": [],
                    "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "source": "none"},
                    "cost": {"usd": None, "source": "none"},
                    "error": f"响应解析失败：{redact(exc, 160)}", "error_class": "protocol"}
    return last or {"ok": False, "error": "无可用后端", "error_class": "no_provider",
                    "backend": "", "primary": primary, "fallback": False, "tool_calls": [],
                    "content": "", "usage": {"input_tokens": 0, "output_tokens": 0,
                                             "total_tokens": 0, "source": "none"},
                    "cost": {"usd": None, "source": "none"}}


def chat_stream(
    messages: list[dict],
    *,
    tools: list[dict] | None = None,
    tool_choice: Any = None,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    temperature: float = 0.2,
    timeout: float = DEFAULT_TIMEOUT,
    providers_allow: list[str] | None = None,
    on_provider: Any = None,
):
    """Yield normalized stream events. Falls back to a non-stream call on failure."""
    need_tools = bool(tools)
    names, reason, table = _select_providers(require_tools=need_tools, providers_allow=providers_allow)
    if not names:
        yield {"type": "error", "error": reason, "error_class": "no_provider"}
        return
    primary = names[0]
    attempted: list[str] = []
    for name in names:
        p = table[name]
        if not p["stream"]:
            continue
        attempted.append(name)
        if on_provider:
            on_provider(name)
        payload = _payload(p, messages, tools=tools, tool_choice=tool_choice,
                           max_tokens=max_tokens, temperature=temperature, stream=True,
                           response_format=None)
        started = time.monotonic()
        usage_raw: Any = None
        content_parts: list[str] = []
        tool_calls: dict[int, dict] = {}
        finish = ""
        try:
            with _request(p["url"], p["key"], payload, timeout, p["extra_headers"]) as resp:
                for raw_line in resp:
                    line = raw_line.decode("utf-8", "replace").strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    chunk = line[5:].strip()
                    if chunk == "[DONE]":
                        break
                    try:
                        data = json.loads(chunk)
                    except ValueError:
                        continue
                    if data.get("usage"):
                        usage_raw = data["usage"]
                    choices = data.get("choices") or []
                    if not choices:
                        continue
                    choice = choices[0]
                    delta = choice.get("delta") or {}
                    text = delta.get("content")
                    if isinstance(text, str) and text:
                        content_parts.append(text)
                        yield {"type": "content", "text": text}
                    for tc in delta.get("tool_calls") or []:
                        try:
                            idx = int(tc.get("index") or 0)
                        except (TypeError, ValueError):
                            idx = 0
                        slot = tool_calls.setdefault(idx, {"id": "", "type": "function",
                                                          "function": {"name": "", "arguments": ""}})
                        if tc.get("id"):
                            slot["id"] = str(tc["id"])
                        fn = tc.get("function") or {}
                        if fn.get("name"):
                            slot["function"]["name"] += str(fn["name"])
                        if fn.get("arguments"):
                            slot["function"]["arguments"] += str(fn["arguments"])
                        yield {"type": "tool_call_delta", "index": idx,
                               "id": slot["id"], "name": slot["function"]["name"],
                               "arguments": slot["function"]["arguments"]}
                    if choice.get("finish_reason"):
                        finish = str(choice["finish_reason"])
            latency = int((time.monotonic() - started) * 1000)
            usage = normalize_usage(
                usage_raw,
                prompt_text=lambda: _prompt_text(messages),
                completion_text=lambda: "".join(content_parts),
            )
            _record(name, ok=True, latency_ms=latency)
            yield {"type": "done", "backend": name, "primary": primary,
                   "fallback": name != primary, "model": p["model"],
                   "finish_reason": finish, "usage": usage,
                   "cost": _cost(p, usage), "latency_ms": latency, "reason": reason,
                   "tool_calls": [tool_calls[i] for i in sorted(tool_calls)]}
            return
        except ProviderError as exc:
            _record(name, ok=False, error=f"{exc.code}: {exc}")
            if exc.retryable and name != names[-1]:
                continue
            yield {"type": "error", "error": redact(str(exc), 300), "error_class": exc.code,
                   "backend": name}
            return
        except (ValueError, TypeError) as exc:
            _record(name, ok=False, error=f"protocol: {exc}")
            yield {"type": "error", "error": f"流式响应解析失败：{redact(exc, 160)}",
                   "error_class": "protocol", "backend": name}
            return
    # No streaming-capable provider succeeded: fall back to one non-stream call.
    result = chat(messages, tools=tools, tool_choice=tool_choice, max_tokens=max_tokens,
                  temperature=temperature, timeout=timeout, providers_allow=providers_allow)
    if result.get("ok"):
        if result.get("content"):
            yield {"type": "content", "text": result["content"]}
        yield {"type": "done", **{k: result.get(k) for k in (
            "backend", "primary", "fallback", "model", "finish_reason", "usage",
            "cost", "latency_ms", "tool_calls")}, "reason": result.get("reason", "")}
        return
    yield {"type": "error", "error": result.get("error", "无可用后端"),
           "error_class": result.get("error_class", "no_provider")}


def probe(name: str | None = None, *, timeout: float = 20.0) -> dict[str, Any]:
    """Cheap capability probe: one tiny chat call per candidate. Never sends tools."""
    table = providers()
    names = [name] if name else [n for n in route_reason()[0][:1]]
    out: dict[str, Any] = {"ok": False, "results": []}
    for n in names:
        if n not in table:
            out["results"].append({"provider": n, "ok": False, "error": "unknown_provider"})
            continue
        p = table[n]
        if not p["available"]:
            out["results"].append({"provider": n, "ok": False, "error": p["error"] or "unavailable"})
            continue
        res = chat([{"role": "user", "content": "回复 OK"}], max_tokens=8,
                   timeout=timeout, providers_allow=[n])
        out["results"].append({
            "provider": n, "ok": bool(res.get("ok")), "latency_ms": res.get("latency_ms"),
            "model": p["model"], "tools_declared": p["tools"],
            "error": res.get("error", ""),
        })
        out["ok"] = out["ok"] or bool(res.get("ok"))
    return out
