#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VedaX reliable Outbox alert & recovery engine + safe Telegram transport (P0-4 & P1-5).

Guarantees:
  - Persistent SQLite WAL Outbox (`alert_events` + `alert_deliveries`):
    `PENDING` -> `IN_FLIGHT` -> `SENT` | `RETRY` | `DEAD_LETTER` | `CANCELLED`
  - NEVER marks a delivery `SENT` until Telegram returns `ok=true` with a valid `message_id`
  - Zero recipients => event recorded, ZERO deliveries marked `SENT`
  - Partial recipient failure => per-recipient independent retry & tracking
  - Crash/restart while `IN_FLIGHT` => lease expiration automatically reclaims to `RETRY`
    (explicitly documented at-least-once delivery semantics)
  - Strict P1-5 recovery invariant: NEVER recovers on `UNKNOWN`, `STALE`, missing fields,
    or collector timeout; requires fresh `HEALTHY` evidence for the exact signal
  - Re-checks live authorization and subscription before every send (unsubscribed users never notified)
  - Strict HTML escaping & Bot Token / hidden URL redaction
"""
from __future__ import annotations

import dataclasses
import datetime
import html
import json
import re
import threading
import time
import urllib.error
import urllib.request
from community_transport import telegram_request
from typing import Any, Callable

import vedax_state

DEFAULT_COOLDOWN_SEC = 300
DEFAULT_TZ_OFFSET_HOURS = 8
DEFAULT_RECOVERY_CONFIRMATIONS = 1
DEFAULT_DELIVERY_MAX_ATTEMPTS = 5
DEFAULT_LEASE_SEC = 30.0

_SECRET_PATTERNS = re.compile(
    r"(bot\d{6,14}:[A-Za-z0-9_-]{20,64}|"
    r"Bearer\s+\S+|"
    r"sk-[A-Za-z0-9_-]{8,}|"
    r"\b(?:token|api_key|apikey|secret|password|passwd|cookie)\s*[=:]\s*\S+)",
    re.I,
)


def redact_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    s = str(text or "")
    for sec in extra_secrets:
        if sec and len(sec) >= 6:
            s = s.replace(sec, "<REDACTED>")
    s = _SECRET_PATTERNS.sub("<REDACTED>", s)
    return s


def fmt_ts_tz(ts: float | int | None, tz_offset_hours: int = DEFAULT_TZ_OFFSET_HOURS) -> str:
    if ts is None:
        return "UNKNOWN"
    tz = datetime.timezone(datetime.timedelta(hours=int(tz_offset_hours)))
    dt = datetime.datetime.fromtimestamp(float(ts), tz=tz)
    sign = "+" if tz_offset_hours >= 0 else "-"
    hh = abs(int(tz_offset_hours))
    return dt.strftime("%Y-%m-%d %H:%M:%S") + f" UTC{sign}{hh:02d}:00"


@dataclasses.dataclass
class SendResult:
    ok: bool
    message_id: int | None = None
    error: str = ""
    retry_after: float | None = None
    permanent: bool = False


class AlertSubscriberStore:
    """Persistent private-chat-only subscriber registry backed by SQLite WAL."""

    def __init__(self, state_store: vedax_state.StateStore):
        self.state_store = state_store

    def register_private(
        self,
        user_id: int,
        chat_id: int,
        chat_type: str,
        *,
        enabled: bool | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        return self.state_store.upsert_subscriber(
            user_id, chat_id, chat_type, enabled=enabled, now=now
        )

    def get_subscription(self, user_id: int) -> dict[str, Any] | None:
        return self.state_store.get_subscriber(user_id)

    def active_recipients(self, allowed_user_ids: set[int]) -> list[dict[str, Any]]:
        return self.state_store.active_subscribers(allowed_user_ids)


class TelegramSender:
    """Safe Telegram sendMessage client with structured delivery evidence & token redaction."""

    def __init__(
        self,
        bot_token: str,
        *,
        max_attempts: int = 3,
        max_retry_after: float = 30.0,
        timeout: float = 10.0,
        urlopen_fn: Callable[..., Any] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        log_fn: Callable[[str], None] | None = None,
        extra_secrets: tuple[str, ...] = (),
    ):
        self._token = (bot_token or "").strip()
        self.max_attempts = max(1, int(max_attempts))
        self.max_retry_after = max(1.0, float(max_retry_after))
        self.timeout = float(timeout)
        self._urlopen = urlopen_fn or telegram_request
        self._sleep = sleep_fn or time.sleep
        self._log = log_fn or (lambda _m: None)
        self._extra_secrets = tuple(s for s in (self._token, *extra_secrets) if s)

    def _safe_log(self, msg: str) -> None:
        self._log(redact_text(msg, self._extra_secrets))

    def send_message_once(
        self,
        chat_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> SendResult:
        """Perform a single Telegram sendMessage attempt and return verifiable delivery evidence."""
        if not self._token or not chat_id:
            self._safe_log("TelegramSender: missing bot token or chat_id")
            return SendResult(ok=False, error="missing_token_or_chat_id", permanent=True)

        url = f"https://api.telegram.org/bot{self._token}/sendMessage"
        payload_obj: dict[str, Any] = {
            "chat_id": int(chat_id),
            "text": text,
            "disable_web_page_preview": True,
        }
        if parse_mode:
            payload_obj["parse_mode"] = parse_mode
        if reply_markup:
            payload_obj["reply_markup"] = reply_markup

        for fallback_try in range(2):
            data = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(
                url, data=data, headers={"Content-Type": "application/json"}
            )
            try:
                with self._urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    body = json.loads(raw)
                if isinstance(body, dict) and body.get("ok") is True:
                    msg_id = (body.get("result") or {}).get("message_id")
                    if isinstance(msg_id, int) and not isinstance(msg_id, bool) and msg_id > 0:
                        return SendResult(ok=True, message_id=msg_id)
                    # Reject ambiguous response lacking message_id as unverified!
                    return SendResult(ok=False, error="missing_telegram_message_id", permanent=False)
                err_desc = redact_text(str(body)[:180], self._extra_secrets)
                self._safe_log(f"sendMessage ok=False: {err_desc}")
                return SendResult(ok=False, error=err_desc, permanent=False)
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    detail = exc.read().decode("utf-8", "replace")[:300]
                except Exception:  # noqa: BLE001
                    pass
                safe_detail = redact_text(detail[:180], self._extra_secrets)
                self._safe_log(f"sendMessage HTTP {exc.code}: {safe_detail}")
                if exc.code == 429:
                    retry_after = 1.0
                    try:
                        parsed = json.loads(detail)
                        retry_after = float((parsed.get("parameters") or {}).get("retry_after") or 1.0)
                    except (ValueError, TypeError):
                        retry_after = 1.0
                    return SendResult(
                        ok=False,
                        error=f"HTTP 429 retry_after={retry_after}",
                        retry_after=min(max(0.5, retry_after), self.max_retry_after),
                        permanent=False,
                    )
                if exc.code == 400 and "parse entities" in detail and payload_obj.get("parse_mode") and fallback_try == 0:
                    plain = html.unescape(re.sub(r"<[^>]+>", "", text))
                    payload_obj = {
                        "chat_id": int(chat_id),
                        "text": plain,
                        "disable_web_page_preview": True,
                    }
                    if reply_markup:
                        payload_obj["reply_markup"] = reply_markup
                    continue
                is_perm = 400 <= exc.code < 500 and exc.code not in (408, 429)
                return SendResult(ok=False, error=f"HTTP {exc.code}: {safe_detail}", permanent=is_perm)
            except Exception as exc:  # noqa: BLE001
                safe_err = redact_text(f"{type(exc).__name__}: {exc}", self._extra_secrets)[:180]
                self._safe_log(f"sendMessage error: {safe_err}")
                return SendResult(ok=False, error=safe_err, permanent=False)

        return SendResult(ok=False, error="send_failed", permanent=False)

    def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> bool:
        """Bounded-retry interactive reply helper (for direct command replies)."""
        for attempt in range(1, self.max_attempts + 1):
            res = self.send_message_once(
                chat_id, text, reply_markup=reply_markup, parse_mode=parse_mode
            )
            if res.ok:
                return True
            if res.permanent or attempt >= self.max_attempts:
                return False
            delay = res.retry_after if res.retry_after is not None else min(2.0 ** (attempt - 1), 4.0)
            self._sleep(delay)
        return False

    def edit_message_text(
        self,
        chat_id: int,
        message_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> bool:
        """Edit an existing Telegram bot message safely (used for 2-step confirm & approval locks)."""
        if not self._token or not chat_id or not message_id:
            return False
        url = f"https://api.telegram.org/bot{self._token}/editMessageText"
        payload_obj: dict[str, Any] = {
            "chat_id": int(chat_id),
            "message_id": int(message_id),
            "text": text,
            "disable_web_page_preview": True,
        }
        if parse_mode:
            payload_obj["parse_mode"] = parse_mode
        if reply_markup is not None:
            payload_obj["reply_markup"] = reply_markup
        data = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        try:
            with self._urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8", "replace"))
            return bool(isinstance(body, dict) and body.get("ok") is True)
        except Exception as exc:  # noqa: BLE001
            self._safe_log(f"editMessageText error: {type(exc).__name__}: {exc}")
            return False

    def answer_callback_query(
        self,
        callback_query_id: str,
        *,
        text: str = "",
        show_alert: bool = False,
    ) -> bool:
        """Answer a Telegram callback_query cleanly with token redaction."""
        if not self._token or not callback_query_id:
            return False
        url = f"https://api.telegram.org/bot{self._token}/answerCallbackQuery"
        payload_obj: dict[str, Any] = {"callback_query_id": str(callback_query_id)}
        if text:
            payload_obj["text"] = str(text)[:190]
        if show_alert:
            payload_obj["show_alert"] = True
        data = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        try:
            with self._urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8", "replace"))
            return bool(isinstance(body, dict) and body.get("ok") is True)
        except Exception as exc:  # noqa: BLE001
            self._safe_log(f"answerCallbackQuery error: {type(exc).__name__}: {exc}")
            return False


def format_alert_message(
    record: dict[str, Any],
    *,
    tz_offset_hours: int = DEFAULT_TZ_OFFSET_HOURS,
    extra_secrets: tuple[str, ...] = (),
) -> str:
    sev = str(record.get("severity") or "WARNING").upper()
    icon = "🚨" if sev == "CRITICAL" else "⚠️"
    title = "VedaX Critical Alert" if sev == "CRITICAL" else "VedaX Warning Alert"
    node = html.escape(redact_text(record.get("node") or "cluster", extra_secrets))
    ev_type = html.escape(redact_text(record.get("event_type") or "ALERT", extra_secrets))
    summary = html.escape(redact_text(record.get("summary") or "", extra_secrets))
    last_known = html.escape(redact_text(record.get("last_known_status") or "UNKNOWN", extra_secrets))
    freshness = html.escape(redact_text(record.get("data_freshness") or "UNKNOWN", extra_secrets))
    detected_at = html.escape(fmt_ts_tz(record.get("first_seen"), tz_offset_hours))

    lines = [
        f"{icon} <b>{title}</b>",
        "",
        f"<b>Node:</b> <code>{node}</code>",
        f"<b>Event:</b> <code>{ev_type}</code>",
    ]
    if summary:
        lines.append(f"<b>Summary:</b> {summary}")
    lines.extend([
        f"<b>Last Known Status:</b> <code>{last_known}</code>",
        f"<b>Detected At:</b> <code>{detected_at}</code>",
        f"<b>Data Freshness:</b> <code>{freshness}</code>",
    ])
    return "\n".join(lines)


def format_recovery_message(
    record: dict[str, Any],
    current_status: str,
    data_freshness: str,
    *,
    tz_offset_hours: int = DEFAULT_TZ_OFFSET_HOURS,
    extra_secrets: tuple[str, ...] = (),
) -> str:
    node = html.escape(redact_text(record.get("node") or "cluster", extra_secrets))
    ev_type = str(record.get("event_type") or "EVENT").upper()
    rec_event = "HOST RECOVERED" if ev_type == "HOST OFFLINE" else f"{ev_type} RECOVERED"
    rec_event_esc = html.escape(redact_text(rec_event, extra_secrets))
    cur_esc = html.escape(redact_text(current_status or "HEALTHY", extra_secrets))
    fresh_esc = html.escape(redact_text(data_freshness or "UNKNOWN", extra_secrets))
    rec_at = html.escape(fmt_ts_tz(record.get("recovery_time"), tz_offset_hours))

    lines = [
        "✅ <b>VedaX Recovery</b>",
        "",
        f"<b>Node:</b> <code>{node}</code>",
        f"<b>Event:</b> <code>{rec_event_esc}</code>",
        f"<b>Current Status:</b> <code>{cur_esc}</code>",
        f"<b>Recovered At:</b> <code>{rec_at}</code>",
        f"<b>Data Freshness:</b> <code>{fresh_esc}</code>",
    ]
    return "\n".join(lines)


class AlertEngine:
    """SQLite-backed Outbox alert engine enforcing P0-4 reliable delivery & P1-5 honest recovery."""

    def __init__(
        self,
        state_store: vedax_state.StateStore,
        *,
        cooldown_sec: int = DEFAULT_COOLDOWN_SEC,
        recovery_confirmations: int = DEFAULT_RECOVERY_CONFIRMATIONS,
        delivery_max_attempts: int = DEFAULT_DELIVERY_MAX_ATTEMPTS,
        lease_seconds: float = DEFAULT_LEASE_SEC,
        tz_offset_hours: int = DEFAULT_TZ_OFFSET_HOURS,
    ):
        self.state_store = state_store
        self.cooldown_sec = max(0, int(cooldown_sec))
        self.recovery_confirmations = max(1, int(recovery_confirmations))
        self.delivery_max_attempts = max(1, int(delivery_max_attempts))
        self.lease_seconds = max(0.5, float(lease_seconds))
        self.tz_offset_hours = int(tz_offset_hours)

    def get_active_events(self) -> list[dict[str, Any]]:
        return self.state_store.get_active_alert_events()

    def get_recent_recoveries(self, limit: int = 5) -> list[dict[str, Any]]:
        return self.state_store.get_recent_recovered_events(limit=limit)

    def record_collection_failure(self, *, now: float | None = None) -> int:
        """Explicit streak interruption rule: collection outage resets healthy_streak & last_healthy_obs_id."""
        def _tx(con) -> int:
            cur = con.execute(
                """
                UPDATE alert_events
                SET healthy_streak = 0, last_healthy_obs_id = NULL
                WHERE current_state = 'active' AND (healthy_streak != 0 OR last_healthy_obs_id IS NOT NULL)
                """
            )
            return int(cur.rowcount or 0)

        return int(self.state_store._with_conn(True, _tx))

    def _extract_observation_id(self, health: dict[str, Any]) -> str:
        raw = str(health.get("observation_id") or "").strip()
        if raw:
            return raw
        obs = health.get("observed_at")
        if obs is not None:
            return f"ts:{int(obs)}"
        return ""

    def evaluate_and_enqueue(
        self,
        health: dict[str, Any],
        recipients: list[dict[str, Any]],
        *,
        now: float | None = None,
        extra_secrets: tuple[str, ...] = (),
    ) -> dict[str, int]:
        """Atomically reconcile health signals with alert_events and enqueue Outbox deliveries.

        Streak & Recovery Guarantees (v1.1.1):
          - Distinct observation_id required: repeating the same cached sample counts AT MOST ONCE.
          - Any collection outage / UNKNOWN / STALE / FAULT signal immediately resets healthy_streak=0.
          - Per-recipient recovery: ONLY recipients whose `kind='alert'` delivery for this `event_id`
            was actually `SENT` AND who remain authorized & actively subscribed receive recovery.
          - IN_FLIGHT alerts are NOT overtaken by recovery; late confirmation triggers per-recipient
            follow-up recovery strictly after the fault alert is confirmed SENT.
        """
        if not isinstance(health, dict):
            self.record_collection_failure(now=now)
            return {"events_opened": 0, "events_recovered": 0, "deliveries_enqueued": 0}
        # Collector outage / empty snapshot => interrupt streaks & ZERO false recoveries!
        if health.get("overall_status") == "UNKNOWN" and health.get("observed_at") is None:
            self.record_collection_failure(now=now)
            return {"events_opened": 0, "events_recovered": 0, "deliveries_enqueued": 0}

        ts = float(time.time() if now is None else now)
        obs_id = self._extract_observation_id(health)
        cluster_fresh = str(health.get("freshness") or "UNKNOWN").upper()
        signals: dict[str, dict[str, Any]] = health.get("signals") if isinstance(health.get("signals"), dict) else {}
        incidents: list[dict[str, Any]] = [
            s for s in (health.get("incidents") or [])
            if isinstance(s, dict) and s.get("incident_key")
        ]
        nodes_map = health.get("nodes") if isinstance(health.get("nodes"), dict) else {}
        valid_recips = [
            r for r in (recipients or [])
            if isinstance(r, dict)
            and r.get("enabled") is True
            and r.get("chat_type") == "private"
            and isinstance(r.get("user_id"), int)
            and isinstance(r.get("chat_id"), int)
            and r["chat_id"] > 0
        ]

        stats = {"events_opened": 0, "events_recovered": 0, "deliveries_enqueued": 0}

        def _tx(con) -> dict[str, int]:
            prior_nodes = {
                str(r["node"]): str(r["status"])
                for r in con.execute("SELECT node, status FROM alert_node_status").fetchall()
            }

            def _enqueue_for_targets(
                event_id: str,
                event_key: str,
                kind: str,
                msg_text: str,
                btn: str,
                targets: list[dict[str, Any]],
            ) -> int:
                enq = 0
                for rec in targets:
                    did = vedax_state.new_id("dlv-")
                    cur = con.execute(
                        """
                        INSERT OR IGNORE INTO alert_deliveries(
                            delivery_id, event_id, event_key, kind,
                            recipient_user_id, recipient_chat_id, message_text, button_label,
                            delivery_state, attempts, max_attempts, next_attempt_at,
                            lease_expires_at, claim_token, claim_gen,
                            last_error, telegram_message_id, created_at, sent_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, NULL, NULL, 0, NULL, NULL, ?, NULL)
                        """,
                        (
                            did, event_id, event_key, kind,
                            int(rec["user_id"]), int(rec["chat_id"]), msg_text, btn,
                            self.delivery_max_attempts, ts, ts,
                        ),
                    )
                    if cur.rowcount == 1:
                        enq += 1
                return enq

            # 1. Process FAULT incidents
            for inc in incidents:
                ekey = str(inc["incident_key"])
                sid = str(inc.get("signal_id") or ekey)
                node = str(inc.get("node") or "cluster")
                prior_st = prior_nodes.get(node, "UNKNOWN")

                active_row = con.execute(
                    "SELECT * FROM alert_events WHERE event_key = ? AND current_state = 'active' LIMIT 1",
                    (ekey,),
                ).fetchone()

                if active_row is None:
                    last_rec = con.execute(
                        "SELECT last_episode_at FROM alert_events WHERE event_key = ? AND current_state = 'recovered' "
                        "ORDER BY last_episode_at DESC LIMIT 1",
                        (ekey,),
                    ).fetchone()
                    cooldown_ok = (last_rec is None) or ((ts - float(last_rec["last_episode_at"])) >= self.cooldown_sec)
                    ev_id = vedax_state.new_id("ev-")
                    rec_dict = {
                        "event_id": ev_id,
                        "event_key": ekey,
                        "signal_id": sid,
                        "event_type": str(inc.get("event_type") or "ALERT"),
                        "severity": str(inc.get("severity") or "WARNING"),
                        "node": node,
                        "summary": str(inc.get("summary") or inc.get("reason") or ""),
                        "first_seen": ts,
                        "last_seen": ts,
                        "current_state": "active",
                        "recovery_time": None,
                        "last_known_status": prior_st,
                        "data_freshness": str(inc.get("freshness") or "UNKNOWN"),
                    }
                    con.execute(
                        """
                        INSERT INTO alert_events(
                            event_id, event_key, signal_id, event_type, severity, node, summary,
                            first_seen, last_seen, current_state, recovery_time,
                            last_known_status, data_freshness, alert_enqueued, recovery_enqueued,
                            healthy_streak, last_healthy_obs_id, last_eval_obs_id, last_episode_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL, ?, ?, 0, 0, 0, NULL, ?, ?)
                        """,
                        (
                            ev_id, ekey, sid, rec_dict["event_type"], rec_dict["severity"],
                            node, rec_dict["summary"], ts, ts, prior_st,
                            rec_dict["data_freshness"], obs_id or None,
                            float(last_rec["last_episode_at"]) if last_rec is not None else 0.0,
                        ),
                    )
                    stats["events_opened"] += 1
                    if cooldown_ok and valid_recips:
                        msg_text = format_alert_message(
                            rec_dict, tz_offset_hours=self.tz_offset_hours, extra_secrets=extra_secrets
                        )
                        enq = _enqueue_for_targets(ev_id, ekey, "alert", msg_text, "打开 VedaX Dashboard", valid_recips)
                        if enq > 0:
                            con.execute(
                                "UPDATE alert_events SET alert_enqueued = 1, last_episode_at = ? WHERE event_id = ?",
                                (ts, ev_id),
                            )
                            stats["deliveries_enqueued"] += enq
                else:
                    ev_id = str(active_row["event_id"])
                    con.execute(
                        """
                        UPDATE alert_events
                        SET last_seen = ?, severity = ?, summary = ?, data_freshness = ?,
                            healthy_streak = 0, last_healthy_obs_id = NULL, last_eval_obs_id = ?
                        WHERE event_id = ?
                        """,
                        (
                            ts,
                            str(inc.get("severity") or active_row["severity"]),
                            str(inc.get("summary") or inc.get("reason") or active_row["summary"]),
                            str(inc.get("freshness") or active_row["data_freshness"]),
                            obs_id or None,
                            ev_id,
                        ),
                    )
                    if int(active_row["alert_enqueued"]) == 0 and valid_recips:
                        last_ep = float(active_row["last_episode_at"] or 0.0)
                        if last_ep <= 0.0 or (ts - last_ep) >= self.cooldown_sec:
                            rec_dict = dict(active_row)
                            rec_dict.update({
                                "severity": str(inc.get("severity") or active_row["severity"]),
                                "summary": str(inc.get("summary") or inc.get("reason") or active_row["summary"]),
                                "data_freshness": str(inc.get("freshness") or active_row["data_freshness"]),
                            })
                            msg_text = format_alert_message(
                                rec_dict, tz_offset_hours=self.tz_offset_hours, extra_secrets=extra_secrets
                            )
                            enq = _enqueue_for_targets(ev_id, ekey, "alert", msg_text, "打开 VedaX Dashboard", valid_recips)
                            if enq > 0:
                                con.execute(
                                    "UPDATE alert_events SET alert_enqueued = 1, last_episode_at = ? WHERE event_id = ?",
                                    (ts, ev_id),
                                )
                                stats["deliveries_enqueued"] += enq

            # 2. Strict P1-5 & v1.1.1 Recovery:
            #    - Must be cluster FRESH + signal FRESH HEALTHY + DISTINCT observation_id!
            #    - Any non-HEALTHY/STALE/UNKNOWN signal resets streak & last_healthy_obs_id.
            #    - Per-recipient recovery: ONLY recipients with SENT alert for this event_id!
            active_rows = con.execute(
                "SELECT * FROM alert_events WHERE current_state = 'active'"
            ).fetchall()
            for row in active_rows:
                ev_id = str(row["event_id"])
                ekey = str(row["event_key"])
                sid = str(row["signal_id"])
                sig = signals.get(sid)

                if (
                    cluster_fresh != "FRESH"
                    or sig is None
                    or sig.get("status") != "HEALTHY"
                    or sig.get("freshness") != "FRESH"
                ):
                    if int(row["healthy_streak"]) != 0 or row["last_healthy_obs_id"] is not None:
                        con.execute(
                            "UPDATE alert_events SET healthy_streak = 0, last_healthy_obs_id = NULL, last_eval_obs_id = ? WHERE event_id = ?",
                            (obs_id or None, ev_id),
                        )
                    continue

                # Missing observation_id cannot prove distinct sample -> do not advance
                if not obs_id:
                    continue

                # Duplicate cached sample read repeatedly -> counts AT MOST ONCE!
                prev_healthy_obs = str(row["last_healthy_obs_id"] or "")
                if prev_healthy_obs and prev_healthy_obs == obs_id:
                    continue

                next_streak = int(row["healthy_streak"]) + 1
                if next_streak < self.recovery_confirmations:
                    con.execute(
                        "UPDATE alert_events SET healthy_streak = ?, last_healthy_obs_id = ?, last_eval_obs_id = ? WHERE event_id = ?",
                        (next_streak, obs_id, obs_id, ev_id),
                    )
                    continue

                # Confirmed recovery!
                node = str(row["node"])
                node_obj = nodes_map.get(node) if isinstance(nodes_map.get(node), dict) else None
                cur_status = str(node_obj.get("status") or "ONLINE") if node_obj else str(health.get("overall_status") or "HEALTHY")
                rec_fresh = str(sig.get("freshness") or "FRESH")
                con.execute(
                    """
                    UPDATE alert_events
                    SET current_state = 'recovered',
                        recovery_time = ?,
                        healthy_streak = ?,
                        last_healthy_obs_id = ?,
                        last_eval_obs_id = ?,
                        last_episode_at = ?,
                        recovery_cur_status = ?,
                        recovery_freshness = ?
                    WHERE event_id = ?
                    """,
                    (ts, next_streak, obs_id, obs_id, ts, cur_status, rec_fresh, ev_id),
                )
                stats["events_recovered"] += 1

                # Cancel still-unsent PENDING/RETRY alerts for this recovered episode
                con.execute(
                    """
                    UPDATE alert_deliveries
                    SET delivery_state = 'CANCELLED', last_error = 'recovered_before_send'
                    WHERE event_id = ? AND kind = 'alert' AND delivery_state IN ('PENDING', 'RETRY')
                    """,
                    (ev_id,),
                )

                # Per-recipient confirmation: ONLY recipients whose alert was ACTUALLY SENT!
                # Note: Recipients with IN_FLIGHT alerts are NOT enqueued here so recovery NEVER
                # arrives ahead of an IN_FLIGHT fault alert; if that IN_FLIGHT alert later confirms SENT,
                # mark_delivery_sent_and_maybe_enqueue_recovery() commits SENT + recovery atomically!
                sent_rows = con.execute(
                    """
                    SELECT DISTINCT recipient_user_id, recipient_chat_id
                    FROM alert_deliveries
                    WHERE event_id = ? AND kind = 'alert' AND delivery_state = 'SENT'
                    """,
                    (ev_id,),
                ).fetchall()
                sent_pairs = {(int(r["recipient_user_id"]), int(r["recipient_chat_id"])) for r in sent_rows}
                valid_pairs = {(int(rec["user_id"]), int(rec["chat_id"])) for rec in valid_recips}
                eligible_recips = [
                    rec for rec in valid_recips
                    if (int(rec["user_id"]), int(rec["chat_id"])) in sent_pairs
                ]
                if eligible_recips:
                    rec_dict = dict(row)
                    rec_dict["recovery_time"] = ts
                    rec_msg = format_recovery_message(
                        rec_dict,
                        cur_status,
                        rec_fresh,
                        tz_offset_hours=self.tz_offset_hours,
                        extra_secrets=extra_secrets,
                    )
                    enq = _enqueue_for_targets(ev_id, ekey, "recovery", rec_msg, "查看完整看板", eligible_recips)
                    if enq > 0:
                        con.execute("UPDATE alert_events SET recovery_enqueued = 1 WHERE event_id = ?", (ev_id,))
                        stats["deliveries_enqueued"] += enq
                # Record CANCELLED recovery tombstones for SENT recipients who are unsubscribed/deauthorized
                # at recovery time so later reconciliation or re-subscription never sends stale recoveries.
                for suid, scid in sent_pairs - valid_pairs:
                    did_can = vedax_state.new_id("dlv-")
                    con.execute(
                        """
                        INSERT OR IGNORE INTO alert_deliveries(
                            delivery_id, event_id, event_key, kind,
                            recipient_user_id, recipient_chat_id, message_text, button_label,
                            delivery_state, attempts, max_attempts, next_attempt_at,
                            lease_expires_at, claim_token, claim_gen,
                            last_error, telegram_message_id, created_at, sent_at
                        ) VALUES (?, ?, ?, 'recovery', ?, ?, '', '查看完整看板', 'CANCELLED', 0, ?, ?, NULL, NULL, 0, 'ineligible_at_recovery', NULL, ?, NULL)
                        """,
                        (did_can, ev_id, ekey, suid, scid, self.delivery_max_attempts, ts, ts),
                    )

            # 3. Record latest known node status (only when fresh & not UNKNOWN/STALE)
            for host_id, node_obj in nodes_map.items():
                if (
                    isinstance(node_obj, dict)
                    and node_obj.get("status")
                    and node_obj["status"] not in ("UNKNOWN", "STALE")
                ):
                    con.execute(
                        """
                        INSERT INTO alert_node_status(node, status, updated_at)
                        VALUES(?, ?, ?)
                        ON CONFLICT(node) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at
                        """,
                        (str(host_id), str(node_obj["status"]), ts),
                    )
            return stats

        return self.state_store._with_conn(True, _tx)

    def _format_recovery_from_event(
        self,
        ev_row: dict[str, Any],
        *,
        extra_secrets: tuple[str, ...] = (),
    ) -> str:
        cur_status = str(ev_row.get("recovery_cur_status") or "ONLINE")
        fresh = str(ev_row.get("recovery_freshness") or "FRESH")
        return format_recovery_message(
            ev_row,
            cur_status,
            fresh,
            tz_offset_hours=self.tz_offset_hours,
            extra_secrets=extra_secrets,
        )

    def reconcile_pending_recoveries(
        self,
        allowed_user_ids: set[int],
        *,
        now: float | None = None,
        extra_secrets: tuple[str, ...] = (),
    ) -> dict[str, int]:
        """Durable post-crash reconciliation: rebuild missing per-recipient recoveries for any
        recovered event whose alert was confirmed SENT without a corresponding recovery row.

        Preserves strict invariants:
          - Only recipients whose `kind='alert'` actually reached `SENT` qualify.
          - Checks LIVE authorization (`allowed_user_ids`) and LIVE private subscription.
          - Idempotent across restarts via `UNIQUE(event_id, kind, recipient_chat_id)`.
          - Ineligible recipients receive a `CANCELLED` recovery record instead of pending delivery.
        """
        ts = float(time.time() if now is None else now)

        def _tx(con) -> dict[str, int]:
            rows = con.execute(
                """
                SELECT e.*,
                       d.recipient_user_id AS alert_user_id,
                       d.recipient_chat_id AS alert_chat_id
                FROM alert_deliveries d
                JOIN alert_events e ON e.event_id = d.event_id
                LEFT JOIN alert_deliveries r
                  ON r.event_id = d.event_id
                 AND r.kind = 'recovery'
                 AND r.recipient_chat_id = d.recipient_chat_id
                WHERE d.kind = 'alert'
                  AND d.delivery_state = 'SENT'
                  AND e.current_state = 'recovered'
                  AND r.delivery_id IS NULL
                ORDER BY COALESCE(e.recovery_time, e.last_seen) ASC
                """
            ).fetchall()
            enqueued = 0
            cancelled = 0
            for r in rows:
                ev = dict(r)
                ev_id = str(ev["event_id"])
                ekey = str(ev["event_key"])
                uid = int(ev["alert_user_id"])
                cid = int(ev["alert_chat_id"])
                sub = con.execute(
                    "SELECT chat_id, chat_type, enabled FROM alert_subscribers WHERE user_id = ?",
                    (uid,),
                ).fetchone()
                eligible = (
                    uid in allowed_user_ids
                    and sub is not None
                    and bool(sub["enabled"])
                    and str(sub["chat_type"]) == "private"
                    and int(sub["chat_id"]) == cid
                )
                did_rec = vedax_state.new_id("dlv-")
                if eligible:
                    rec_msg = self._format_recovery_from_event(ev, extra_secrets=extra_secrets)
                    cur = con.execute(
                        """
                        INSERT OR IGNORE INTO alert_deliveries(
                            delivery_id, event_id, event_key, kind,
                            recipient_user_id, recipient_chat_id, message_text, button_label,
                            delivery_state, attempts, max_attempts, next_attempt_at,
                            lease_expires_at, claim_token, claim_gen,
                            last_error, telegram_message_id, created_at, sent_at
                        ) VALUES (?, ?, ?, 'recovery', ?, ?, ?, '查看完整看板', 'PENDING', 0, ?, ?, NULL, NULL, 0, NULL, NULL, ?, NULL)
                        """,
                        (did_rec, ev_id, ekey, uid, cid, rec_msg, self.delivery_max_attempts, ts, ts),
                    )
                    if cur.rowcount == 1:
                        con.execute("UPDATE alert_events SET recovery_enqueued = 1 WHERE event_id = ?", (ev_id,))
                        enqueued += 1
                else:
                    reason = "user_deauthorized_at_reconcile" if uid not in allowed_user_ids else "recipient_unsubscribed_at_reconcile"
                    cur = con.execute(
                        """
                        INSERT OR IGNORE INTO alert_deliveries(
                            delivery_id, event_id, event_key, kind,
                            recipient_user_id, recipient_chat_id, message_text, button_label,
                            delivery_state, attempts, max_attempts, next_attempt_at,
                            lease_expires_at, claim_token, claim_gen,
                            last_error, telegram_message_id, created_at, sent_at
                        ) VALUES (?, ?, ?, 'recovery', ?, ?, '', '查看完整看板', 'CANCELLED', 0, ?, ?, NULL, NULL, 0, ?, NULL, ?, NULL)
                        """,
                        (did_rec, ev_id, ekey, uid, cid, self.delivery_max_attempts, ts, reason, ts),
                    )
                    if cur.rowcount == 1:
                        cancelled += 1
            return {"enqueued": enqueued, "cancelled": cancelled}

        return self.state_store._with_conn(True, _tx)

    def _enqueue_late_recovery_for_recipient(
        self,
        ev_row: dict[str, Any],
        user_id: int,
        chat_id: int,
        *,
        now: float,
        extra_secrets: tuple[str, ...] = (),
    ) -> bool:
        """Enqueue per-recipient recovery strictly AFTER a late-confirmed IN_FLIGHT fault alert."""
        ev_id = str(ev_row["event_id"])
        ekey = str(ev_row["event_key"])
        rec_msg = self._format_recovery_from_event(ev_row, extra_secrets=extra_secrets)

        def _tx(con) -> bool:
            did = vedax_state.new_id("dlv-")
            cur = con.execute(
                """
                INSERT OR IGNORE INTO alert_deliveries(
                    delivery_id, event_id, event_key, kind,
                    recipient_user_id, recipient_chat_id, message_text, button_label,
                    delivery_state, attempts, max_attempts, next_attempt_at,
                    lease_expires_at, claim_token, claim_gen,
                    last_error, telegram_message_id, created_at, sent_at
                ) VALUES (?, ?, ?, 'recovery', ?, ?, ?, '查看完整看板', 'PENDING', 0, ?, ?, NULL, NULL, 0, NULL, NULL, ?, NULL)
                """,
                (
                    did, ev_id, ekey, int(user_id), int(chat_id), rec_msg,
                    self.delivery_max_attempts, now, now,
                ),
            )
            if cur.rowcount == 1:
                con.execute("UPDATE alert_events SET recovery_enqueued = 1 WHERE event_id = ?", (ev_id,))
                return True
            return False

        return bool(self.state_store._with_conn(True, _tx))

    def process_outbox(
        self,
        sender: TelegramSender,
        *,
        allowed_user_ids: set[int],
        subscriber_store: AlertSubscriberStore,
        miniapp_url: str = "",
        now: float | None = None,
        now_fn: Callable[[], float] | None = None,
        limit: int = 20,
        extra_secrets: tuple[str, ...] = (),
        auto_renew_lease: bool = True,
        heartbeat_interval: float | None = None,
    ) -> dict[str, int]:
        """Claim due Outbox deliveries one-by-one with per-item lease verification, heartbeat renewal,
        generation fencing, and atomic SENT + late-recovery commit.

        Delivery semantics (at-least-once):
          - Waiting deliveries are never held in an expiring pre-claimed batch while an earlier send blocks.
          - Before every `send_message_once()`, ownership (`claim_token`, `claim_gen`, unexpired lease) is verified.
          - If heartbeat renewal fails or ownership is lost, the worker stops immediately without starting new sends.
          - Telegram `sendMessage` lacks an idempotency key: if Telegram accepts a message and the worker crashes
            or loses its lease before committing `SENT`, a retry may deliver a duplicate (honest at-least-once).
        """
        _now = now_fn if now_fn is not None else ((lambda: float(now)) if now is not None else time.time)
        summary = {
            "claimed": 0,
            "sent": 0,
            "retried": 0,
            "dead_letter": 0,
            "cancelled": 0,
            "fenced": 0,
            "late_recoveries_enqueued": 0,
            "reconciled_recoveries": 0,
            "aborted_on_lease_loss": 0,
        }

        # Reconcile any recovery rows missed due to a crash between alert confirmation and enqueue
        rec_stats = self.reconcile_pending_recoveries(
            allowed_user_ids, now=_now(), extra_secrets=extra_secrets
        )
        summary["reconciled_recoveries"] += int(rec_stats.get("enqueued", 0))

        max_items = max(1, int(limit))
        worker_lease_lost = threading.Event()

        for _ in range(max_items):
            if worker_lease_lost.is_set():
                summary["aborted_on_lease_loss"] = 1
                break
            claimed = self.state_store.claim_due_deliveries(
                limit=1, lease_seconds=self.lease_seconds, now=_now()
            )
            if not claimed:
                break
            dlv = claimed[0]
            summary["claimed"] += 1

            did = str(dlv["delivery_id"])
            ev_id = str(dlv["event_id"])
            kind = str(dlv["kind"])
            uid = int(dlv["recipient_user_id"])
            cid = int(dlv["recipient_chat_id"])
            claim_token = str(dlv["claim_token"])
            claim_gen = int(dlv.get("claim_gen") or 0)

            # 1. Re-verify LIVE authorization & LIVE subscription before transmitting
            if uid not in allowed_user_ids:
                if self.state_store.mark_delivery_cancelled(
                    did, "user_deauthorized", claim_token=claim_token, claim_gen=claim_gen
                ):
                    summary["cancelled"] += 1
                else:
                    summary["fenced"] += 1
                    worker_lease_lost.set()
                    summary["aborted_on_lease_loss"] = 1
                    break
                continue
            sub = subscriber_store.get_subscription(uid)
            if not sub or not sub.get("enabled") or sub.get("chat_type") != "private" or int(sub.get("chat_id", 0)) != cid:
                if self.state_store.mark_delivery_cancelled(
                    did, "recipient_unsubscribed", claim_token=claim_token, claim_gen=claim_gen
                ):
                    summary["cancelled"] += 1
                else:
                    summary["fenced"] += 1
                    worker_lease_lost.set()
                    summary["aborted_on_lease_loss"] = 1
                    break
                continue

            # 2. Prevent sending obsolete fault alert after recovery has already occurred
            if kind == "alert":
                ev_pre = self.state_store.get_alert_event(ev_id)
                if ev_pre is not None and str(ev_pre.get("current_state")) == "recovered":
                    if self.state_store.mark_delivery_cancelled(
                        did, "recovered_before_send", claim_token=claim_token, claim_gen=claim_gen
                    ):
                        summary["cancelled"] += 1
                    else:
                        summary["fenced"] += 1
                        worker_lease_lost.set()
                        summary["aborted_on_lease_loss"] = 1
                        break
                    continue

            # 3. Verify & extend THIS delivery's active claim (token + generation + unexpired lease)
            #    IMMEDIATELY before calling external Telegram send_message_once()!
            try:
                claim_ok = self.state_store.verify_and_renew_delivery_claim(
                    did, claim_token, claim_gen, lease_seconds=self.lease_seconds, now=_now()
                )
            except Exception:  # noqa: BLE001
                claim_ok = False
            if not claim_ok:
                summary["fenced"] += 1
                worker_lease_lost.set()
                summary["aborted_on_lease_loss"] = 1
                break

            markup = None
            if miniapp_url and miniapp_url.startswith("https://"):
                lbl = str(dlv.get("button_label") or "打开 VedaX Dashboard")
                markup = {"inline_keyboard": [[{"text": lbl, "web_app": {"url": miniapp_url}}]]}

            # 4. Maintain lease heartbeat while Telegram HTTP request is in flight;
            #    any renewal failure flags `worker_lease_lost` so no subsequent task is started.
            stop_hb = threading.Event()
            hb_thread: threading.Thread | None = None
            if auto_renew_lease:
                hb_iv = (
                    max(0.02, float(heartbeat_interval))
                    if heartbeat_interval is not None
                    else max(0.05, min(float(self.lease_seconds) / 3.0, 5.0))
                )

                def _hb(d_id: str = did, tok: str = claim_token, gen: int = claim_gen) -> None:
                    while not stop_hb.wait(hb_iv):
                        try:
                            ok_r = self.state_store.renew_delivery_lease(
                                d_id, tok, claim_gen=gen, lease_seconds=self.lease_seconds, now=_now()
                            )
                        except Exception:  # noqa: BLE001
                            ok_r = False
                        if not ok_r:
                            worker_lease_lost.set()
                            break

                hb_thread = threading.Thread(target=_hb, name=f"vedax-outbox-hb-{did}", daemon=True)
                hb_thread.start()

            try:
                res = sender.send_message_once(cid, str(dlv["message_text"]), reply_markup=markup)
            finally:
                stop_hb.set()
                if hb_thread is not None:
                    hb_thread.join(timeout=1.0)

            now_after = _now()
            if res.ok and res.message_id:
                tx_res = self.state_store.mark_delivery_sent_and_maybe_enqueue_recovery(
                    did,
                    res.message_id,
                    claim_token=claim_token,
                    claim_gen=claim_gen,
                    allowed_user_ids=allowed_user_ids,
                    format_recovery_fn=lambda ev_d: self._format_recovery_from_event(
                        ev_d, extra_secrets=extra_secrets
                    ),
                    delivery_max_attempts=self.delivery_max_attempts,
                    now=now_after,
                )
                if not tx_res.get("recorded"):
                    summary["fenced"] += 1
                    worker_lease_lost.set()
                    summary["aborted_on_lease_loss"] = 1
                    break
                summary["sent"] += 1
                if tx_res.get("recovery_enqueued"):
                    summary["late_recoveries_enqueued"] += 1
            else:
                if kind == "alert":
                    ev_post = self.state_store.get_alert_event(ev_id)
                    if ev_post is not None and str(ev_post.get("current_state")) == "recovered":
                        if self.state_store.mark_delivery_cancelled(
                            did, "recovered_while_in_flight", claim_token=claim_token, claim_gen=claim_gen
                        ):
                            summary["cancelled"] += 1
                        else:
                            summary["fenced"] += 1
                            worker_lease_lost.set()
                            summary["aborted_on_lease_loss"] = 1
                            break
                        if worker_lease_lost.is_set():
                            summary["aborted_on_lease_loss"] = 1
                            break
                        continue
                new_state = self.state_store.mark_delivery_retry_or_dead(
                    did,
                    res.error or "telegram_send_failed",
                    claim_token=claim_token,
                    claim_gen=claim_gen,
                    retry_delay=res.retry_after,
                    permanent=res.permanent,
                    now=now_after,
                )
                if new_state == "STALE_CLAIM":
                    summary["fenced"] += 1
                    worker_lease_lost.set()
                    summary["aborted_on_lease_loss"] = 1
                    break
                elif new_state == "DEAD_LETTER":
                    summary["dead_letter"] += 1
                else:
                    summary["retried"] += 1

            if worker_lease_lost.is_set():
                summary["aborted_on_lease_loss"] = 1
                break
        return summary
