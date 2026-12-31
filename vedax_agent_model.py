#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Agno Model adapter backed by the VedaX unified LLM router.

Agno keeps ownership of the agent loop (tools, history, sessions). This adapter
only translates agno Messages <-> the existing VedaX model routing, and enforces
per-run budgets/deadline/cancel before every provider call.
"""
from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Iterator

from agno.exceptions import ModelProviderError
from agno.models.base import Model
from agno.models.message import Message as AgnoMessage
from agno.models.response import ModelResponse
from agno.utils.message import normalize_tool_messages, reformat_tool_call_ids

import vedax_llm


def _openai_messages(messages: list[AgnoMessage]) -> list[dict[str, Any]]:
    normalized = normalize_tool_messages(messages)
    normalized = reformat_tool_call_ids(normalized, provider="openai_chat")
    out: list[dict[str, Any]] = []
    for msg in normalized:
        content = msg.get_content(use_compressed_content=False)
        item: dict[str, Any] = {"role": msg.role or "user", "content": content if content is not None else ""}
        if msg.name:
            item["name"] = msg.name
        if msg.tool_call_id:
            item["tool_call_id"] = msg.tool_call_id
        if msg.tool_calls:
            item["tool_calls"] = msg.tool_calls
        out.append(item)
    return out


@dataclass
class VedaXRouterModel(Model):
    id: str = "vedax-router"
    name: str = "VedaXRouter"
    provider: str = "VedaX"

    max_output_tokens: int = field(default_factory=lambda: int(os.environ.get(
        "VEDAX_AGENT_MAX_OUTPUT_TOKENS", os.environ.get("VEDAX_LLM_MAX_TOKENS", "1200"))))
    deadline: float = 0.0
    cancel_check: Callable[[], bool] | None = None
    on_call: Callable[[dict[str, Any]], None] | None = None
    on_delta: Callable[[str], None] | None = None
    on_provider: Callable[[str], None] | None = None
    providers_allow: list[str] | None = None

    steps: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cost_usd: float = 0.0
    cost_known: bool = True
    usage_source: str = "none"
    last_backend: str = ""
    last_model: str = ""
    max_tokens_per_run: int = field(default_factory=lambda: int(os.environ.get(
        "VEDAX_AGENT_MAX_TOKENS_PER_RUN", "24000")))
    max_cost_usd: float = field(default_factory=lambda: float(os.environ.get(
        "VEDAX_AGENT_MAX_COST_USD", "0.20")))

    # ---- guards
    def _check_guard(self) -> None:
        if self.cancel_check and self.cancel_check():
            raise ModelProviderError(message="run_cancelled", model_name=self.name, model_id=self.id)
        if self.deadline and time.time() > self.deadline:
            raise ModelProviderError(message="run_timeout", model_name=self.name, model_id=self.id)
        if self.steps >= int(os.environ.get("VEDAX_AGENT_MAX_STEPS", "12")):
            raise ModelProviderError(message="max_steps_exceeded", model_name=self.name, model_id=self.id)
        if self.total_tokens >= self.max_tokens_per_run:
            raise ModelProviderError(message="token_budget_exceeded", model_name=self.name, model_id=self.id)
        if self.max_cost_usd > 0 and self.cost_known and self.cost_usd >= self.max_cost_usd:
            raise ModelProviderError(message="cost_budget_exceeded", model_name=self.name, model_id=self.id)

    def _account(self, result: dict[str, Any]) -> None:
        usage = result.get("usage") or {}
        self.input_tokens += int(usage.get("input_tokens") or 0)
        self.output_tokens += int(usage.get("output_tokens") or 0)
        self.total_tokens += int(usage.get("total_tokens") or 0)
        self.usage_source = usage.get("source") or "none"
        cost = result.get("cost") or {}
        usd = cost.get("usd")
        if isinstance(usd, (int, float)):
            self.cost_usd += float(usd)
        else:
            self.cost_known = False
        self.last_backend = str(result.get("backend") or "")
        self.last_model = str(result.get("model") or "")
        if self.on_call:
            try:
                self.on_call({
                    "backend": self.last_backend,
                    "primary": result.get("primary"),
                    "fallback": bool(result.get("fallback")),
                    "model": self.last_model,
                    "usage": usage,
                    "cost": cost,
                    "latency_ms": result.get("latency_ms"),
                    "error": result.get("error") or "",
                })
            except Exception:  # noqa: BLE001 - telemetry must not kill the run
                pass

    def _remaining_timeout(self) -> float:
        return max(5.0, min(vedax_llm.DEFAULT_TIMEOUT,
                            (self.deadline - time.time()) if self.deadline else vedax_llm.DEFAULT_TIMEOUT))

    @staticmethod
    def _assistant_timer(assistant: Any, *, start: bool) -> None:
        metrics = getattr(assistant, "metrics", None) if assistant is not None else None
        if metrics is None:
            return
        try:
            if start:
                metrics.start_timer()
            else:
                metrics.stop_timer()
        except Exception:  # noqa: BLE001
            pass

    # ---- agno Model protocol
    def invoke(self, *args, **kwargs) -> ModelResponse:
        messages: list[AgnoMessage] = kwargs.get("messages") or (args[0] if args else [])
        tools = kwargs.get("tools")
        tool_choice = kwargs.get("tool_choice")
        assistant = kwargs.get("assistant_message")
        response_format = kwargs.get("response_format")
        self._check_guard()
        self.steps += 1
        self._assistant_timer(assistant, start=True)
        timeout = self._remaining_timeout()
        result = vedax_llm.chat(
            _openai_messages(messages),
            tools=self._format_tools(tools) if tools else None,
            tool_choice=tool_choice,
            max_tokens=self.max_output_tokens,
            temperature=0.2,
            timeout=timeout,
            require_tools=bool(tools),
            response_format=response_format if isinstance(response_format, dict) else None,
            providers_allow=self.providers_allow,
        )
        self._assistant_timer(assistant, start=False)
        self._account(result)
        if not result.get("ok"):
            raise ModelProviderError(
                message=vedax_llm.redact(result.get("error") or "model_unavailable", 240),
                status_code=0, model_name=self.name, model_id=self.id)
        return self._to_model_response(result)

    async def ainvoke(self, *args, **kwargs) -> ModelResponse:
        return await asyncio.to_thread(self.invoke, *args, **kwargs)

    def _to_model_response(self, result: dict[str, Any]) -> ModelResponse:
        usage = result.get("usage") or {}
        content = result.get("content") or None
        calls = result.get("tool_calls") or []
        mr = ModelResponse(role="assistant")
        if content:
            mr.content = content
        if calls:
            mr.tool_calls = calls
        mr.input_tokens = int(usage.get("input_tokens") or 0)
        mr.output_tokens = int(usage.get("output_tokens") or 0)
        mr.total_tokens = int(usage.get("total_tokens") or 0)
        mr.provider_data = {"backend": result.get("backend"), "model": result.get("model"),
                            "fallback": bool(result.get("fallback"))}
        return mr

    def invoke_stream(self, *args, **kwargs) -> Iterator[ModelResponse]:
        messages: list[AgnoMessage] = kwargs.get("messages") or (args[0] if args else [])
        tools = kwargs.get("tools")
        tool_choice = kwargs.get("tool_choice")
        assistant = kwargs.get("assistant_message")
        self._assistant_timer(assistant, start=True)
        self._check_guard()
        self.steps += 1
        timeout = self._remaining_timeout()
        final: dict[str, Any] = {}
        for event in vedax_llm.chat_stream(
            _openai_messages(messages),
            tools=self._format_tools(tools) if tools else None,
            tool_choice=tool_choice,
            max_tokens=self.max_output_tokens,
            temperature=0.2,
            timeout=timeout,
            providers_allow=self.providers_allow,
            on_provider=self.on_provider,
        ):
            if self.cancel_check and self.cancel_check():
                raise ModelProviderError(message="run_cancelled", model_name=self.name, model_id=self.id)
            if self.deadline and time.time() > self.deadline:
                raise ModelProviderError(message="run_timeout", model_name=self.name, model_id=self.id)
            kind = event.get("type")
            if kind == "content":
                text = event.get("text") or ""
                if text:
                    if self.on_delta:
                        try:
                            self.on_delta(text)
                        except Exception:  # noqa: BLE001
                            pass
                    yield ModelResponse(role="assistant", content=text)
            elif kind == "done":
                final = event
            elif kind == "error":
                err = vedax_llm.redact(event.get("error") or "model_unavailable", 240)
                raise ModelProviderError(message=f"{event.get('error_class') or 'error'}: {err}",
                                         model_name=self.name, model_id=self.id)
        if not final:
            raise ModelProviderError(message="empty_stream", model_name=self.name, model_id=self.id)
        self._account(final)
        tail = ModelResponse(role="assistant")
        if final.get("tool_calls"):
            tail.tool_calls = final["tool_calls"]
        tail.input_tokens = int((final.get("usage") or {}).get("input_tokens") or 0)
        tail.output_tokens = int((final.get("usage") or {}).get("output_tokens") or 0)
        tail.total_tokens = int((final.get("usage") or {}).get("total_tokens") or 0)
        tail.provider_data = {"backend": final.get("backend"), "model": final.get("model")}
        self._assistant_timer(assistant, start=False)
        yield tail

    async def ainvoke_stream(self, *args, **kwargs) -> AsyncIterator[ModelResponse]:
        loop = asyncio.get_running_loop()
        gen = self.invoke_stream(*args, **kwargs)
        it = iter(gen)
        while True:
            try:
                item = await loop.run_in_executor(None, next, it)
            except StopIteration:
                return
            yield item

    def _parse_provider_response(self, response: Any, **kwargs) -> ModelResponse:
        if isinstance(response, ModelResponse):
            return response
        if isinstance(response, dict):
            return self._to_model_response(response)
        raise ModelProviderError(message="unsupported_response", model_name=self.name, model_id=self.id)

    def _parse_provider_response_delta(self, response: Any) -> ModelResponse:
        if isinstance(response, ModelResponse):
            return response
        if isinstance(response, dict):
            mr = ModelResponse()
            if response.get("type") == "content":
                mr.content = response.get("text") or ""
            if response.get("type") == "done":
                mr.tool_calls = response.get("tool_calls") or []
            return mr
        raise ModelProviderError(message="unsupported_delta", model_name=self.name, model_id=self.id)

    def get_provider(self) -> str:
        return self.last_backend or self.provider

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "provider": self.provider,
                "model": self.last_model, "backend": self.last_backend}
