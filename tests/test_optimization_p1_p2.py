#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Targeted regression & unit tests for P1/P2 reuse and performance optimizations."""
from __future__ import annotations

import io
import json
import os
import secrets
import tempfile
import unittest
from unittest import mock

import vedax_agent
import vedax_api_utils
import vedax_knowledge
import vedax_llm
import vedax_sqlite


class FakeHandler:
    def __init__(self, path: str = "/", body: bytes = b""):
        self.path = path
        self.headers = {"Content-Length": str(len(body))}
        self.rfile = io.BytesIO(body)
        self.replies: list[tuple[int, dict]] = []

    def _json(self, code: int, data: dict) -> None:
        self.replies.append((code, data))


class TestOptimizationP1P2(unittest.TestCase):
    def test_open_sqlite_wal_cache_and_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "sub", "test.sqlite3")
            vedax_sqlite.reset_wal_cache(db)
            con1 = vedax_sqlite.open_sqlite(db, ensure_dir=True, wal=True, synchronous="FULL", foreign_keys=True)
            try:
                mode = con1.execute("PRAGMA journal_mode").fetchone()[0].lower()
                fk = con1.execute("PRAGMA foreign_keys").fetchone()[0]
                self.assertEqual(mode, "wal")
                self.assertEqual(fk, 1)
            finally:
                con1.close()
            # Second connection hits WAL cache and still enforces per-connection PRAGMAs
            con2 = vedax_sqlite.open_sqlite(db, ensure_dir=True, wal=True, synchronous="FULL", foreign_keys=True)
            try:
                self.assertEqual(con2.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                self.assertEqual(con2.execute("SELECT 1").fetchone()[0], 1)
            finally:
                con2.close()
            # Invalid synchronous mode raises ValueError and closes handle cleanly
            with self.assertRaises(ValueError):
                vedax_sqlite.open_sqlite(db, synchronous="BOGUS")

    def test_open_sqlite_chmod_600_tracked_separately_from_wal(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "state.sqlite3")
            vedax_sqlite.reset_wal_cache(db)
            con1 = vedax_sqlite.open_sqlite(db, wal=True, chmod_600=False)
            con1.close()
            # Subsequent caller requesting chmod_600=True MUST still call os.chmod
            with mock.patch("vedax_sqlite.os.chmod") as m_chmod:
                con2 = vedax_sqlite.open_sqlite(db, wal=True, chmod_600=True)
                con2.close()
                m_chmod.assert_called_once_with(os.path.abspath(db), 0o600)
            # Third caller with chmod_600=True hits _CHMOD_READY cache
            with mock.patch("vedax_sqlite.os.chmod") as m_chmod2:
                con3 = vedax_sqlite.open_sqlite(db, wal=True, chmod_600=True)
                con3.close()
                m_chmod2.assert_not_called()

    def test_api_utils_require_capability(self):
        h = FakeHandler()
        ok = vedax_api_utils.require_capability(h, {"capabilities": ["a"], "capabilities_version": 7}, "b")
        self.assertFalse(ok)
        self.assertEqual(len(h.replies), 1)
        code, body = h.replies[0]
        self.assertEqual(code, 403)
        self.assertEqual(body["code"], "capability_required")
        self.assertEqual(body["missing"], ["b"])
        self.assertEqual(body["capabilities_version"], 7)

        h2 = FakeHandler()
        self.assertTrue(vedax_api_utils.require_capability(h2, {"capabilities": ["b"]}, "b"))
        self.assertEqual(h2.replies, [])

    def test_knowledge_format_context_reuses_precomputed_results(self):
        with tempfile.TemporaryDirectory() as td:
            kb = vedax_knowledge.KnowledgeBase(db_path=os.path.join(td, "kb.sqlite3"))
            search_calls = 0
            orig_search = kb.search

            def tracked(*a, **kw):
                nonlocal search_calls
                search_calls += 1
                return orig_search(*a, **kw)

            kb.search = tracked  # type: ignore[method-assign]
            sample = [{
                "source": "docs/ops.md", "version": "1.0", "git_commit": "abc",
                "heading": "Backup", "excerpt": "Check WAL mode", "injection_suspected": False,
            }]
            txt = kb.format_context("backup", 4, results=sample)
            self.assertIn("<project_knowledge", txt)
            self.assertIn("docs/ops.md", txt)
            self.assertEqual(search_calls, 0)
            self.assertEqual(kb.format_context("backup", 4, results=[]), "")
            self.assertEqual(search_calls, 0)

    def test_agent_safe_json_single_pass(self):
        small = vedax_agent._safe_json({"ok": True, "n": 1}, 200)
        self.assertEqual(json.loads(small), {"ok": True, "n": 1})
        big = vedax_agent._safe_json({"msg": "x" * 500}, 100)
        parsed = json.loads(big)
        self.assertTrue(parsed["truncated"])
        self.assertEqual(len(parsed["text"]), 100)

    def test_llm_env_cache_invalidation_and_lazy_usage(self):
        prev = os.environ.get("VEDAX_LLM_PROVIDERS")
        try:
            os.environ["VEDAX_LLM_PROVIDERS"] = json.dumps({
                "p1": {"url": "https://example.invalid/v1/chat/completions", "key": secrets.token_urlsafe(18), "model": "m1", "tools": True, "priority": 10},
            })
            names1, _, tbl1 = vedax_llm._select_providers(require_tools=True)
            self.assertEqual(names1, ["p1"])
            self.assertIn("p1", tbl1)

            # Mutating env invalidates cache immediately
            os.environ["VEDAX_LLM_PROVIDERS"] = json.dumps({
                "p2": {"url": "https://example.invalid/v1/chat/completions", "key": secrets.token_urlsafe(18), "model": "m2", "tools": True, "priority": 5},
            })
            names2, _, tbl2 = vedax_llm._select_providers(require_tools=True)
            self.assertEqual(names2, ["p2"])
            self.assertNotIn("p1", tbl2)

            # Lazy prompt_text callable must NOT be invoked when provider returns usage
            called = False

            def boom():
                nonlocal called
                called = True
                return "should not run"

            u = vedax_llm.normalize_usage(
                {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
                prompt_text=boom,
                completion_text=boom,
            )
            self.assertFalse(called)
            self.assertEqual(u["source"], "provider")
            self.assertEqual(u["total_tokens"], 150)

            # Fallback calls lazy callable when provider usage is absent
            u2 = vedax_llm.normalize_usage(None, prompt_text=lambda: "hello world", completion_text=lambda: "ok")
            self.assertEqual(u2["source"], "estimated")
            self.assertGreater(u2["total_tokens"], 0)

            # Mutating VEDAX_LLM_TOOLS_<NAME> without changing VEDAX_LLM_PROVIDERS invalidates cache
            os.environ["VEDAX_LLM_PROVIDERS"] = json.dumps({
                "myprov": {"url": "https://example.invalid/v1/chat/completions", "key": secrets.token_urlsafe(18), "model": "m3"},
            })
            os.environ.pop("VEDAX_LLM_TOOLS_MYPROV", None)
            self.assertFalse(vedax_llm.providers()["myprov"]["tools"])
            os.environ["VEDAX_LLM_TOOLS_MYPROV"] = "1"
            self.assertTrue(vedax_llm.providers()["myprov"]["tools"])
            # Mutating returned nested dicts does not corrupt cached provider entry
            p_copy = vedax_llm.providers()["myprov"]
            p_copy["extra"]["injected"] = True
            self.assertNotIn("injected", vedax_llm.providers()["myprov"]["extra"])
        finally:
            os.environ.pop("VEDAX_LLM_TOOLS_MYPROV", None)
            if prev is None:
                os.environ.pop("VEDAX_LLM_PROVIDERS", None)
            else:
                os.environ["VEDAX_LLM_PROVIDERS"] = prev


if __name__ == "__main__":
    unittest.main()
