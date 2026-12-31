#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v1.2.3.0 — agent run SSE stream (read-only compatibility patch)."""
from __future__ import annotations

import io
import json
import os
import sys
import unittest

DASH_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if DASH_DIR not in sys.path:
    sys.path.insert(0, DASH_DIR)

import vedax_agent  # noqa: E402
import vedax_agent_api  # noqa: E402

OWNER = {"user_id": 1, "role": "OWNER", "capabilities": frozenset({"agent.chat"})}


class FakeHandler:
    def __init__(self):
        self.wfile = io.BytesIO()
        self.headers_out: list[tuple[str, str]] = []
        self.code = 0

    def send_response(self, code: int) -> None:
        self.code = code

    def send_header(self, key: str, value: str) -> None:
        self.headers_out.append((key, value))

    def end_headers(self) -> None:
        pass

    def frames(self):
        raw = self.wfile.getvalue().decode("utf-8")
        out = []
        for block in raw.split("\n\n"):
            data = []
            event = "message"
            for line in block.split("\n"):
                if line.startswith("data: "):
                    data.append(line[6:])
                elif line.startswith("event: "):
                    event = line[7:]
            if data:
                out.append((event, json.loads("\n".join(data))))
        return out


class FakeRuntime:
    def __init__(self, snapshots):
        self.snapshots = snapshots
        self.calls = 0

    def get_run(self, ctx, run_id, since=0):
        snap = self.snapshots[min(self.calls, len(self.snapshots) - 1)]
        self.calls += 1
        return {
            **snap,
            "events": [e for e in snap.get("events", []) if e["seq"] > since],
        }


class StreamTests(unittest.TestCase):
    def test_frame_encoding(self):
        frame = vedax_agent_api.sse_frame({"a": 1, "文本": "值"})
        self.assertTrue(frame.endswith(b"\n\n"))
        self.assertIn(b"data: ", frame)
        self.assertIn("文本".encode("utf-8"), frame)
        named = vedax_agent_api.sse_frame({"status": "FAILED"}, event="done")
        self.assertTrue(named.startswith(b"event: done\n"))

    def test_completed_run_streams_events_and_done(self):
        h = FakeHandler()
        rt = FakeRuntime([{
            "status": vedax_agent.RUN_COMPLETED,
            "content": "ok",
            "events": [
                {"seq": 1, "ts": 1, "type": "run.started", "payload": {}},
                {"seq": 2, "ts": 2, "type": "message.assistant", "payload": {"content": "ok"}},
            ],
        }])
        self.assertTrue(vedax_agent_api.stream_run_events(h, OWNER, rt, "run-1", 0))
        self.assertEqual(h.code, 200)
        headers = dict(h.headers_out)
        self.assertTrue(headers["Content-Type"].startswith("text/event-stream"))
        self.assertEqual(headers["X-Accel-Buffering"], "no")
        frames = h.frames()
        self.assertEqual([f[0] for f in frames], ["message", "message", "done"])
        self.assertEqual(frames[0][1]["seq"], 1)
        self.assertEqual(frames[2][1]["status"], vedax_agent.RUN_COMPLETED)

    def test_since_cursor_filters_events(self):
        h = FakeHandler()
        rt = FakeRuntime([{
            "status": vedax_agent.RUN_FAILED,
            "events": [{"seq": 5, "ts": 5, "type": "run.failed", "payload": {}}],
        }])
        vedax_agent_api.stream_run_events(h, OWNER, rt, "run-2", 4)
        frames = h.frames()
        self.assertEqual(frames[0][1]["seq"], 5)
        self.assertEqual(frames[-1][0], "done")

    def test_running_then_completed(self):
        h = FakeHandler()
        rt = FakeRuntime([
            {"status": vedax_agent.RUN_RUNNING,
             "events": [{"seq": 1, "ts": 1, "type": "tool.started", "payload": {}}]},
            {"status": vedax_agent.RUN_COMPLETED,
             "events": [{"seq": 2, "ts": 2, "type": "run.completed", "payload": {}}]},
        ])
        vedax_agent_api.stream_run_events(h, OWNER, rt, "run-3", 0)
        frames = h.frames()
        seqs = [f[1].get("seq") for f in frames if f[0] == "message"]
        self.assertEqual(seqs, [1, 2])
        self.assertEqual(frames[-1][0], "done")


if __name__ == "__main__":
    unittest.main()
