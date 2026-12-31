#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Report storage, status and history for explicitly authorized agents only."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import threading
import time
import uuid
from typing import Any

from vedax_sqlite import open_sqlite
from vedax_redact import redact_text

DEFAULT_DB = os.path.join(os.environ.get("VC_DATA", ".local"), "security.sqlite3")

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+.-]{0,127}$")

DENY_PATTERNS = (
    "linux-image", "linux-headers", "linux-base", "linux-kbuild", "linux-compiler",
    "grub", "shim", "systemd", "udev", "initramfs-tools", "dracut",
    "openssh-server", "openssh-client", "ssh", "sudo", "pam", "libpam",
    "iptables", "nftables", "ufw", "firewalld", "ifupdown", "network-manager",
    "systemd-networkd", "netplan", "resolvconf", "bind9", "dnsmasq",
    "postgresql", "mysql", "mariadb", "redis", "mongodb", "sqlite3",
    "docker", "containerd", "runc", "podman", "cri-o",
    "nginx", "caddy", "apache2", "haproxy", "traefik",
    "libc6", "libc-bin", "libstdc++6", "gcc", "binutils", "dpkg", "apt",
    "dbus", "polkit", "auditd", "apparmor", "selinux",
    "proxmox", "qemu", "libvirt", "xen",
)
REBOOT_LIKELY = (
    "libc6", "libc-bin", "libstdc++6", "linux-image", "linux-headers",
    "systemd", "udev", "dbus", "glibc", "libssl", "openssl",
)
AUTO_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM"})
MAX_FINDINGS = 500
MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_PACKAGES_PER_TASK = 20



class SecurityError(RuntimeError):
    pass


def db_path() -> str:
    return os.environ.get("VEDAX_SECURITY_DB", DEFAULT_DB)


def now_ts() -> float:
    return time.time()


CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

def clean(value, limit: int = 300) -> str:
    text = CTRL_RE.sub(" ", str(value if value is not None else ""))
    return redact_text(" ".join(text.split()), limit=limit)


def _connect() -> sqlite3.Connection:
    return open_sqlite(
        db_path(),
        timeout=10,
        busy_timeout_ms=5000,
        wal=True,
        foreign_keys=True,
        chmod_600=True,
        ensure_dir=True,
    )


def init_db() -> None:
    path = db_path()
    con = _connect()
    try:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS hosts(
              host_id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL DEFAULT '',
              os_name TEXT NOT NULL DEFAULT '', os_version TEXT NOT NULL DEFAULT '',
              os_codename TEXT NOT NULL DEFAULT '', kernel TEXT NOT NULL DEFAULT '',
              arch TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '',
              last_seen REAL, last_scan_at REAL, last_scan_ok INTEGER NOT NULL DEFAULT 0,
              last_scan_error TEXT NOT NULL DEFAULT '',
              score INTEGER, grade TEXT NOT NULL DEFAULT 'UNKNOWN',
              score_detail TEXT NOT NULL DEFAULT '{}',
              needs_reboot INTEGER NOT NULL DEFAULT 0,
              report_json TEXT NOT NULL DEFAULT '{}',
              updated_at REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS findings(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              host_id TEXT NOT NULL,
              finding_key TEXT NOT NULL,
              kind TEXT NOT NULL DEFAULT 'cve',
              cve TEXT NOT NULL DEFAULT '', package TEXT NOT NULL DEFAULT '',
              source_package TEXT NOT NULL DEFAULT '',
              installed_version TEXT NOT NULL DEFAULT '', fixed_version TEXT NOT NULL DEFAULT '',
              severity TEXT NOT NULL DEFAULT 'UNKNOWN',
              source TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '',
              recommendation TEXT NOT NULL DEFAULT '',
              fix_available INTEGER NOT NULL DEFAULT 0,
              auto_fix_eligible INTEGER NOT NULL DEFAULT 0,
              affected INTEGER NOT NULL DEFAULT 1,
              status TEXT NOT NULL DEFAULT 'open',
              first_seen REAL NOT NULL DEFAULT 0, last_seen REAL NOT NULL DEFAULT 0,
              resolved_at REAL,
              UNIQUE(host_id, finding_key)
            );
            CREATE INDEX IF NOT EXISTS idx_findings_host_status ON findings(host_id, status, severity);
            CREATE TABLE IF NOT EXISTS scans(
              id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT NOT NULL,
              started_at REAL NOT NULL, finished_at REAL NOT NULL,
              ok INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '',
              report_sha256 TEXT NOT NULL DEFAULT '', counts_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS remediations(
              id TEXT PRIMARY KEY, host_id TEXT NOT NULL, requested_by INTEGER NOT NULL DEFAULT 0,
              packages_json TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'pending',
              before_json TEXT NOT NULL DEFAULT '{}', after_json TEXT NOT NULL DEFAULT '{}',
              result_json TEXT NOT NULL DEFAULT '{}', recheck_json TEXT NOT NULL DEFAULT '{}',
              needs_manual INTEGER NOT NULL DEFAULT 0,
              created_at REAL NOT NULL, started_at REAL, finished_at REAL
            );
            CREATE TABLE IF NOT EXISTS policies(
              host_id TEXT PRIMARY KEY,
              auto_remediate INTEGER NOT NULL DEFAULT 0,
              allow_reboot INTEGER NOT NULL DEFAULT 0,
              max_packages INTEGER NOT NULL DEFAULT 5,
              updated_by INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS tasks(
              id TEXT PRIMARY KEY, host_id TEXT NOT NULL,
              kind TEXT NOT NULL, payload_json TEXT NOT NULL DEFAULT '{}',
              status TEXT NOT NULL DEFAULT 'pending', created_by INTEGER NOT NULL DEFAULT 0,
              created_at REAL NOT NULL, claimed_at REAL, finished_at REAL,
              result_json TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_tasks_host_status ON tasks(host_id, status, created_at);
            CREATE TABLE IF NOT EXISTS notifications(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
              host_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '',
              subject TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
              detail TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS audit(
              id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
              actor INTEGER NOT NULL DEFAULT 0, host_id TEXT NOT NULL DEFAULT '',
              action TEXT NOT NULL DEFAULT '', detail_json TEXT NOT NULL DEFAULT '{}',
              result TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS sg_inspections(
              id TEXT PRIMARY KEY,
              host_id TEXT NOT NULL,
              trigger_source TEXT NOT NULL DEFAULT 'manual',
              triggered_by INTEGER NOT NULL DEFAULT 0,
              status TEXT NOT NULL DEFAULT 'ok',
              risk_level TEXT NOT NULL DEFAULT 'UNKNOWN',
              score INTEGER,
              ssh_failed_24h INTEGER NOT NULL DEFAULT 0,
              ssh_unique_ips INTEGER NOT NULL DEFAULT 0,
              listening_port_count INTEGER NOT NULL DEFAULT 0,
              exposed_port_count INTEGER NOT NULL DEFAULT 0,
              failed_unit_count INTEGER NOT NULL DEFAULT 0,
              integrity_drift_count INTEGER NOT NULL DEFAULT 0,
              pending_sec_updates INTEGER NOT NULL DEFAULT 0,
              needs_reboot INTEGER NOT NULL DEFAULT 0,
              alerts_open INTEGER NOT NULL DEFAULT 0,
              summary_json TEXT NOT NULL DEFAULT '{}',
              snapshot_json TEXT NOT NULL DEFAULT '{}',
              error TEXT NOT NULL DEFAULT '',
              started_at REAL NOT NULL, finished_at REAL NOT NULL,
              duration_ms INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_sg_inspections_host_ts
              ON sg_inspections(host_id, started_at DESC);
            CREATE TABLE IF NOT EXISTS sg_alerts(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              inspection_id TEXT NOT NULL,
              host_id TEXT NOT NULL,
              alert_key TEXT NOT NULL,
              category TEXT NOT NULL,
              severity TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'open',
              title TEXT NOT NULL,
              detail_json TEXT NOT NULL DEFAULT '{}',
              first_seen REAL NOT NULL, last_seen REAL NOT NULL,
              resolved_at REAL,
              occurrence_count INTEGER NOT NULL DEFAULT 1,
              UNIQUE(host_id, alert_key)
            );
            CREATE INDEX IF NOT EXISTS idx_sg_alerts_host_status
              ON sg_alerts(host_id, status, severity, last_seen DESC);
            CREATE TABLE IF NOT EXISTS sg_file_baselines(
              host_id TEXT NOT NULL,
              file_path TEXT NOT NULL,
              sha256 TEXT NOT NULL DEFAULT '',
              mode TEXT NOT NULL DEFAULT '',
              uid INTEGER NOT NULL DEFAULT 0,
              gid INTEGER NOT NULL DEFAULT 0,
              size INTEGER NOT NULL DEFAULT 0,
              mtime REAL NOT NULL DEFAULT 0,
              exists_flag INTEGER NOT NULL DEFAULT 1,
              baseline_at REAL NOT NULL,
              last_checked_at REAL NOT NULL,
              last_status TEXT NOT NULL DEFAULT 'ok',
              PRIMARY KEY(host_id, file_path)
            );
            """
        )
        task_columns = {str(row[1]) for row in con.execute("PRAGMA table_info(tasks)")}
        if "auto" not in task_columns:
            con.execute("ALTER TABLE tasks ADD COLUMN auto INTEGER NOT NULL DEFAULT 0")
        con.commit()
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        con.close()


def _audit(con: sqlite3.Connection, actor: int, host_id: str, action: str,
           detail: dict, result: str) -> None:
    con.execute(
        "INSERT INTO audit(ts, actor, host_id, action, detail_json, result) VALUES(?,?,?,?,?,?)",
        (now_ts(), int(actor or 0), host_id, action,
         json.dumps(detail, ensure_ascii=False)[:8000], result[:200]),
    )


def _agents_config() -> dict[str, str]:
    raw = (os.environ.get("VEDAX_SECURITY_AGENTS_JSON") or "").strip()
    if raw:
        try:
            data = json.loads(raw)
        except ValueError:
            return {}
    else:
        return {}
    agents = data.get("agents") if isinstance(data, dict) else None
    if not isinstance(agents, dict):
        return {}
    out = {}
    for host, digest in agents.items():
        if HOST_RE.match(str(host)) and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
            out[str(host)] = digest
    return out


def authenticate_agent(host_id: str, token: str) -> bool:
    import hmac
    host_id = str(host_id or "")
    if not HOST_RE.match(host_id) or not token:
        return False
    digest = _agents_config().get(host_id)
    if not digest:
        return False
    return hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), digest)


def touch_host(host_id: str) -> None:
    if not HOST_RE.match(str(host_id or "")):
        return
    con = _connect()
    try:
        con.execute("INSERT OR IGNORE INTO hosts(host_id, updated_at) VALUES(?,?)",
                    (host_id, now_ts()))
        con.execute("UPDATE hosts SET last_seen=?, updated_at=? WHERE host_id=?",
                    (now_ts(), now_ts(), host_id))
        con.commit()
    finally:
        con.close()


def _severity(value: Any) -> str:
    sev = str(value or "").upper()
    return sev if sev in SEVERITIES else "UNKNOWN"


def _safe_pkg(value: Any) -> str:
    text = clean(value, 160)
    return text if PKG_RE.match(text) else ""


def _denied(pkg: str) -> bool:
    low = pkg.lower()
    return any(low == pat or low.startswith(pat + "-") or low.startswith(pat) for pat in DENY_PATTERNS)


def _reboot_likely(pkg: str) -> bool:
    low = pkg.lower()
    return any(low == pat or low.startswith(pat) for pat in REBOOT_LIKELY)


def _auto_eligible(pkg: str, severity: str, fix_available: bool,
                   requires_reboot: bool) -> bool:
    if not pkg or not fix_available or requires_reboot:
        return False
    if severity not in AUTO_SEVERITIES:
        return False
    return not _denied(pkg)


def _finding_key(item: dict) -> str:
    cve = clean(item.get("cve"), 40).upper()
    pkg = _safe_pkg(item.get("package"))
    check = clean(item.get("check"), 80)
    kind = clean(item.get("kind"), 20) or "cve"
    if cve and pkg:
        return "cve:%s:%s" % (cve, pkg)
    if check:
        return "%s:%s" % (kind, check)
    return "%s:%s" % (kind, pkg or "unknown")


def _normalise_finding(item: dict, now: float) -> dict | None:
    if not isinstance(item, dict):
        return None
    key = _finding_key(item)
    if len(key) > 300:
        return None
    sev = _severity(item.get("severity"))
    cve = clean(item.get("cve"), 40).upper()
    if cve and not CVE_RE.match(cve):
        cve = ""
    pkg = _safe_pkg(item.get("package"))
    fixed = clean(item.get("fixed_version"), 120)
    installed = clean(item.get("installed_version"), 120)
    fix_available = bool(item.get("fix_available"))
    requires_reboot = bool(item.get("requires_reboot")) or _reboot_likely(pkg)
    affected = bool(item.get("affected", True))
    auto = _auto_eligible(pkg, sev, fix_available, requires_reboot)
    if item.get("auto_fix_eligible") is False:
        auto = False
    status = "open"
    if not affected:
        status = "resolved"
    elif str(item.get("status") or "") == "unknown" or sev == "UNKNOWN":
        status = "unknown"
    return {
        "finding_key": key,
        "kind": clean(item.get("kind"), 20) or "cve",
        "cve": cve, "package": pkg,
        "source_package": _safe_pkg(item.get("source_package")),
        "installed_version": installed, "fixed_version": fixed,
        "severity": sev, "source": clean(item.get("source"), 80),
        "summary": clean(item.get("summary"), 600),
        "recommendation": clean(item.get("recommendation"), 400),
        "fix_available": 1 if fix_available else 0,
        "auto_fix_eligible": 1 if auto else 0,
        "affected": 1 if affected else 0,
        "status": status,
        "first_seen": now, "last_seen": now,
    }


def _compute_score(host: sqlite3.Row, findings: list[sqlite3.Row], report: dict,
                   now: float) -> dict:
    last_scan = float(host["last_scan_at"] or 0)
    if not last_scan or not int(host["last_scan_ok"] or 0):
        return {"score": None, "grade": "UNKNOWN",
                "reasons": ["尚无成功的扫描结果，不能判定为安全"],
                "counts": {s: 0 for s in SEVERITIES}, "unknown": True}
    counts = {s: 0 for s in SEVERITIES}
    for row in findings:
        if row["status"] in ("open", "unknown") and int(row["affected"] or 0):
            counts[str(row["severity"])] = counts.get(str(row["severity"]), 0) + 1
    tracker = report.get("tracker") if isinstance(report.get("tracker"), dict) else {}
    unknown = (str(tracker.get("status") or "") != "ok"
               or counts.get("UNKNOWN", 0) > 0)
    deductions = []
    score = 100
    caps = (("CRITICAL", 25, 50), ("HIGH", 10, 30), ("MEDIUM", 3, 15), ("LOW", 1, 5))
    for sev, each, cap in caps:
        if counts.get(sev):
            penalty = min(counts[sev] * each, cap)
            score -= penalty
            deductions.append({"reason": "%s 漏洞 %d 个" % (sev, counts[sev]),
                               "penalty": penalty})
    if int(host["needs_reboot"] or 0):
        score -= 5
        deductions.append({"reason": "需要重启以完成安全更新", "penalty": 5})
    age = now - last_scan
    if age > 48 * 3600:
        score -= 10
        deductions.append({"reason": "扫描结果超过 48 小时未更新", "penalty": 10})
    if now - float(host["last_seen"] or 0) > 24 * 3600:
        score -= 15
        deductions.append({"reason": "Agent 超过 24 小时未上报", "penalty": 15})
    if unknown:
        reason = ("存在 %d 个严重性未知的漏洞，不能判定为安全" % counts.get("UNKNOWN", 0)
                  if counts.get("UNKNOWN", 0) else
                  "漏洞数据库不可用，CVE 状态为未知")
        deductions.append({"reason": reason, "penalty": 0})
    score = max(0, min(100, score))
    if unknown:
        grade = "UNKNOWN"
    elif score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return {"score": score, "grade": grade, "reasons": deductions,
            "counts": counts, "unknown": unknown}


def _notify_events(previous: set[str], current: list[dict]) -> list[dict]:
    out = []
    for item in current:
        if item["status"] != "open" or item["severity"] not in ("CRITICAL", "HIGH"):
            continue
        if item["finding_key"] in previous:
            continue
        out.append({"kind": "security_finding", "severity": item["severity"],
                    "finding": item["finding_key"]})
    return out


def _failed_units(report: dict) -> list[str]:
    units = report.get("failed_units") if isinstance(report.get("failed_units"), list) else []
    return sorted({clean(u, 120) for u in units if clean(u, 120)})[:50]


def _bad_units(report: dict) -> list[str]:
    checks = report.get("checks") if isinstance(report.get("checks"), dict) else {}
    return sorted({str(k)[5:] for k, v in checks.items()
                   if str(k).startswith("unit:") and isinstance(v, dict)
                   and str(v.get("status") or "") == "bad"})[:50]


def _operational_events(old_report: dict, report: dict, scan_ok: bool,
                        previous_reboot: bool) -> list[dict]:
    """Notify only on transitions so a persistent condition is not spammed."""
    events = []
    if scan_ok and bool(report.get("needs_reboot")) and not previous_reboot:
        events.append({"kind": "reboot_needed"})
    if scan_ok:
        new_failed = [u for u in _failed_units(report) if u not in set(_failed_units(old_report))]
        new_bad = [u for u in _bad_units(report) if u not in set(_bad_units(old_report))]
        if new_failed or new_bad:
            events.append({"kind": "service_anomaly",
                           "failed_units": new_failed,
                           "critical_units": new_bad})
    if not scan_ok:
        old_ok = bool(old_report.get("scan_ok")) if old_report else False
        error = clean(report.get("error"), 300)
        old_error = clean(old_report.get("error"), 300) if old_report else ""
        if old_ok or not old_report or error != old_error:
            events.append({"kind": "scan_failure", "error": error or "scan_failed"})
    return events


def ingest_report(host_id: str, report: dict, actor: int = 0) -> dict:
    """Store one validated agent report and recompute score/notifications."""
    init_db()
    if not HOST_RE.match(str(host_id or "")):
        return {"ok": False, "error": "invalid_host_id"}
    if not isinstance(report, dict) or int(report.get("schema") or 0) != 1:
        return {"ok": False, "error": "report_schema_invalid"}
    body = json.dumps(report, ensure_ascii=False)
    if len(body.encode("utf-8")) > MAX_REPORT_BYTES:
        return {"ok": False, "error": "report_too_large"}
    if str(report.get("host_id") or "") != host_id:
        return {"ok": False, "error": "host_id_mismatch"}
    system = report.get("system") if isinstance(report.get("system"), dict) else {}
    tracker = report.get("tracker") if isinstance(report.get("tracker"), dict) else {}
    tracker_status = str(tracker.get("status") or "").lower()
    scan_ok = report.get("scan_ok") is True
    # Never persist the arbitrary original payload, network inventory or raw host identity.
    system = {k: clean(system[k], 100) for k in ("os_name","os_version","os_codename","arch","kernel")
              if isinstance(system.get(k), str)}
    snapshot = {
        "scan_ok": scan_ok, "system":system, "error":clean(report.get("error"), 500) if not scan_ok else "",
        "tracker":{"status":"ok" if tracker_status == "ok" and scan_ok else "unavailable"},
        "failed_units":_failed_units(report),
        "checks":{"unit:"+clean(k, 120):{"status":"bad"} for k in _bad_units(report)},
    }
    scanned_at = now_ts()
    try:
        scanned_at = float(report.get("scanned_at_ts") or scanned_at)
    except (TypeError, ValueError):
        pass
    raw_findings = report.get("findings") if isinstance(report.get("findings"), list) else []
    if len(raw_findings) > MAX_FINDINGS:
        raw_findings = raw_findings[:MAX_FINDINGS]
    normalised = []
    seen = set()
    for item in raw_findings:
        one = _normalise_finding(item, scanned_at)
        if not one or one["finding_key"] in seen:
            return {"ok": False, "error": "invalid_or_duplicate_finding"}
        seen.add(one["finding_key"])
        normalised.append(one)
    report_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    con = _connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        old = con.execute("SELECT * FROM hosts WHERE host_id=?", (host_id,)).fetchone()
        last = con.execute("SELECT MAX(started_at) FROM scans WHERE host_id=?", (host_id,)).fetchone()[0]
        if last is not None and scanned_at <= last:
            con.rollback()
            return {"ok": False, "error": "stale_report"}
        previous = set()
        old_report = {}
        previous_reboot = False
        if old:
            previous_reboot = bool(old["needs_reboot"])
            try:
                old_report = json.loads(old["report_json"] or "{}")
            except ValueError:
                old_report = {}
            for row in con.execute(
                "SELECT finding_key FROM findings WHERE host_id=? AND status='open'", (host_id,)
            ).fetchall():
                previous.add(str(row["finding_key"]))
        con.execute(
            "INSERT INTO hosts(host_id, display_name, os_name, os_version, os_codename,"
            " kernel, arch, agent_version, last_seen, last_scan_at, last_scan_ok,"
            " last_scan_error, needs_reboot, report_json, updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(host_id) DO UPDATE SET"
            " display_name=excluded.display_name, os_name=excluded.os_name,"
            " os_version=excluded.os_version, os_codename=excluded.os_codename,"
            " kernel=excluded.kernel, arch=excluded.arch, agent_version=excluded.agent_version,"
            " last_seen=excluded.last_seen, last_scan_at=excluded.last_scan_at,"
            " last_scan_ok=excluded.last_scan_ok, last_scan_error=excluded.last_scan_error,"
            " needs_reboot=excluded.needs_reboot, report_json=excluded.report_json,"
            " updated_at=excluded.updated_at",
            (
                host_id, clean(system.get("hostname") or host_id, 100),
                clean(system.get("os_name"), 100), clean(system.get("os_version"), 60),
                clean(system.get("os_codename"), 40), clean(system.get("kernel"), 120),
                clean(system.get("arch"), 40), clean(report.get("agent_version"), 40),
                now_ts(), scanned_at if scan_ok else (old["last_scan_at"] if old else None),
                1 if scan_ok else 0,
                clean(report.get("error"), 500) if not scan_ok else "",
                1 if report.get("needs_reboot") else 0,
                json.dumps(snapshot, ensure_ascii=False),
                now_ts(),
            ),
        )
        # A report without a tracker carries no evidence: older agents still
        # send scan_ok=True with tracker.status="unavailable", and letting that
        # through would resolve every finding the host really has.
        if scan_ok and tracker_status == "ok":
            for item in normalised:
                con.execute(
                    "INSERT INTO findings(host_id, finding_key, kind, cve, package,"
                    " source_package, installed_version, fixed_version, severity, source,"
                    " summary, recommendation, fix_available, auto_fix_eligible, affected,"
                    " status, first_seen, last_seen, resolved_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(host_id, finding_key) DO UPDATE SET"
                    " kind=excluded.kind, cve=excluded.cve, package=excluded.package,"
                    " source_package=excluded.source_package,"
                    " installed_version=excluded.installed_version,"
                    " fixed_version=excluded.fixed_version, severity=excluded.severity,"
                    " source=excluded.source, summary=excluded.summary,"
                    " recommendation=excluded.recommendation,"
                    " fix_available=excluded.fix_available,"
                    " auto_fix_eligible=excluded.auto_fix_eligible,"
                    " affected=excluded.affected, status=excluded.status,"
                    " last_seen=excluded.last_seen,"
                    " resolved_at=CASE WHEN excluded.status='open' THEN NULL"
                    " ELSE COALESCE(findings.resolved_at, excluded.last_seen) END",
                    (
                        host_id, item["finding_key"], item["kind"], item["cve"],
                        item["package"], item["source_package"],
                        item["installed_version"], item["fixed_version"],
                        item["severity"], item["source"], item["summary"],
                        item["recommendation"], item["fix_available"],
                        item["auto_fix_eligible"], item["affected"], item["status"],
                        item["first_seen"], item["last_seen"],
                        None if item["status"] == "open" else item["last_seen"],
                    ),
                )
            keys = [item["finding_key"] for item in normalised]
            if keys:
                placeholders = ",".join("?" for _ in keys)
                con.execute(
                    "UPDATE findings SET status='resolved', resolved_at=?"
                    " WHERE host_id=? AND status IN ('open','unknown')"
                    " AND finding_key NOT IN (%s)" % placeholders,
                    (now_ts(), host_id, *keys),
                )
            else:
                con.execute(
                    "UPDATE findings SET status='resolved', resolved_at=?"
                    " WHERE host_id=? AND status IN ('open','unknown')",
                    (now_ts(), host_id),
                )
        host_row = con.execute("SELECT * FROM hosts WHERE host_id=?", (host_id,)).fetchone()
        rows = con.execute(
            "SELECT * FROM findings WHERE host_id=? AND status!='resolved'", (host_id,)
        ).fetchall()
        score = _compute_score(host_row, rows, snapshot, now_ts())
        con.execute(
            "UPDATE hosts SET score=?, grade=?, score_detail=? WHERE host_id=?",
            (score["score"], score["grade"],
             json.dumps(score, ensure_ascii=False), host_id),
        )
        counts = {s: 0 for s in SEVERITIES}
        for item in normalised:
            if item["status"] != "resolved":
                counts[item["severity"]] = counts.get(item["severity"], 0) + 1
        con.execute(
            "INSERT INTO scans(host_id, started_at, finished_at, ok, error,"
            " report_sha256, counts_json) VALUES(?,?,?,?,?,?,?)",
            (host_id, scanned_at, now_ts(), 1 if scan_ok else 0,
             clean(report.get("error"), 500), report_sha,
             json.dumps(counts, ensure_ascii=False)),
        )
        con.execute(
            "INSERT INTO audit(ts, actor, host_id, action, detail_json, result)"
            " VALUES(?,?,?,?,?,?)",
            (now_ts(), int(actor or 0), host_id, "agent_report",
             json.dumps({"sha256": report_sha, "findings": len(normalised),
                         "scan_ok": scan_ok}), "ok"),
        )
        new_critical_high = _notify_events(previous, normalised) if scan_ok and tracker_status == "ok" else []
        events = new_critical_high + _operational_events(
            old_report, report, scan_ok, previous_reboot)
        con.commit()
        return {"ok": True, "score": score, "findings": len(normalised),
                "new_critical_high": new_critical_high, "events": events,
                "scan_ok": scan_ok}
    except sqlite3.Error as exc:
        con.rollback()
        return {"ok": False, "error": "store_unavailable", "detail": type(exc).__name__}
    finally:
        con.close()


def _host_summary(row: sqlite3.Row, counts: dict, now: float) -> dict:
    last_seen = float(row["last_seen"] or 0)
    online = bool(last_seen and now - last_seen < 180)
    score_detail = {}
    try:
        score_detail = json.loads(row["score_detail"] or "{}")
    except ValueError:
        pass
    return {
        "host_id": row["host_id"],
        "display_name": row["display_name"] or row["host_id"],
        "os_name": row["os_name"], "os_version": row["os_version"],
        "os_codename": row["os_codename"], "kernel": row["kernel"], "arch": row["arch"],
        "agent_version": row["agent_version"],
        "online": online, "last_seen": last_seen,
        "last_scan_at": row["last_scan_at"], "last_scan_ok": bool(row["last_scan_ok"]),
        "last_scan_error": row["last_scan_error"],
        "score": row["score"], "grade": row["grade"],
        "score_detail": score_detail,
        "needs_reboot": bool(row["needs_reboot"]),
        "counts": counts,
    }


def list_hosts() -> dict:
    init_db()
    con = _connect()
    try:
        # One explicit read transaction so every SELECT below sees the same WAL
        # snapshot; a concurrent ingest commit must not split hosts and counts.
        con.execute("BEGIN")
        rows = con.execute("SELECT * FROM hosts ORDER BY host_id").fetchall()
        counts_rows = con.execute(
            "SELECT host_id, severity, COUNT(*) AS n FROM findings"
            " WHERE status IN ('open','unknown') AND affected=1 GROUP BY host_id, severity"
        ).fetchall()
    finally:
        con.close()
    counts: dict[str, dict] = {}
    for r in counts_rows:
        counts.setdefault(r["host_id"], {})[r["severity"]] = int(r["n"])
    now = now_ts()
    hosts = []
    for row in rows:
        c = {s: 0 for s in SEVERITIES}
        c.update(counts.get(row["host_id"], {}))
        hosts.append(_host_summary(row, c, now))
    return {"ok": True, "hosts": hosts, "count": len(hosts)}


def get_host(host_id: str) -> dict:
    init_db()
    if not HOST_RE.match(str(host_id or "")):
        return {"ok": False, "error": "invalid_host_id"}
    con = _connect()
    try:
        # One explicit read transaction: the detail rows and every counter below
        # must come from the same WAL snapshot, otherwise an ingest_report()
        # commit landing between two SELECTs tears detail against counts.
        con.execute("BEGIN")
        row = con.execute("SELECT * FROM hosts WHERE host_id=?", (host_id,)).fetchone()
        if not row:
            return {"ok": False, "error": "host_not_found"}
        findings = con.execute(
            "SELECT * FROM findings WHERE host_id=? ORDER BY"
            " CASE WHEN status IN ('open','unknown') AND affected=1 THEN 0 ELSE 1 END,"
            " CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1"
            " WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 WHEN 'INFO' THEN 4 ELSE 5 END,"
            " status, last_seen DESC LIMIT 500", (host_id,)
        ).fetchall()
        # Counters must not be derived from the capped list: a host with more
        # than 500 rows would silently under-report in the UI.
        count_rows = con.execute(
            "SELECT severity, COUNT(*) AS n FROM findings"
            " WHERE host_id=? AND status IN ('open','unknown') AND affected=1"
            " GROUP BY severity", (host_id,)
        ).fetchall()
        status_rows = con.execute(
            "SELECT status, COUNT(*) AS n FROM findings WHERE host_id=? GROUP BY status",
            (host_id,)
        ).fetchall()
        total_row = con.execute(
            "SELECT COUNT(*) AS n FROM findings WHERE host_id=?", (host_id,)
        ).fetchone()
        scans = con.execute(
            "SELECT id, started_at, finished_at, ok, error, counts_json"
            " FROM scans WHERE host_id=? ORDER BY id DESC LIMIT 20", (host_id,)
        ).fetchall()
        rems = con.execute(
            "SELECT * FROM remediations WHERE host_id=? ORDER BY created_at DESC LIMIT 50",
            (host_id,)
        ).fetchall()
        policy = con.execute("SELECT * FROM policies WHERE host_id=?", (host_id,)).fetchone()
        latest_task = con.execute(
            "SELECT id, kind, status, created_at, finished_at, error FROM tasks"
            " WHERE host_id=? ORDER BY created_at DESC LIMIT 1", (host_id,)
        ).fetchone()
    finally:
        con.close()
    counts = {s: 0 for s in SEVERITIES}
    for r in count_rows:
        counts[r["severity"]] = counts.get(r["severity"], 0) + int(r["n"])
    by_status = {str(r["status"]): int(r["n"]) for r in status_rows}
    total_findings = int(total_row["n"] or 0) if total_row else 0
    finding_counts = {
        "active": sum(counts.values()),
        "open": by_status.get("open", 0),
        "unknown": by_status.get("unknown", 0),
        "resolved": by_status.get("resolved", 0),
        "total": total_findings,
        "returned": len(findings),
        "truncated": total_findings > len(findings),
    }
    summary = _host_summary(row, counts, now_ts())
    report = {}
    try:
        report = json.loads(row["report_json"] or "{}")
    except ValueError:
        pass
    return {
        "ok": True, "host": summary,
        "findings": [_finding_dict(f) for f in findings],
        "finding_counts": finding_counts,
        "scans": [dict(s) for s in scans],
        "remediations": [_remediation_dict(r) for r in rems],
        "policy": dict(policy) if policy else {"auto_remediate": 0, "allow_reboot": 0,
                                               "max_packages": 5},
        "latest_task": dict(latest_task) if latest_task else None,
        "pending_security_updates": report.get("pending_security_updates") or [],
        "checks": report.get("checks") or {},
        "tracker": report.get("tracker") or {},
        "system": report.get("system") or {},
        "failed_units": report.get("failed_units") or [],
        "listening_ports": report.get("listening_ports") or [],
    }


def _finding_dict(row: sqlite3.Row) -> dict:
    return {
        "finding_key": row["finding_key"], "kind": row["kind"], "cve": row["cve"],
        "package": row["package"], "source_package": row["source_package"],
        "installed_version": row["installed_version"],
        "fixed_version": row["fixed_version"], "severity": row["severity"],
        "source": row["source"], "summary": row["summary"],
        "recommendation": row["recommendation"],
        "fix_available": bool(row["fix_available"]),
        "auto_fix_eligible": bool(row["auto_fix_eligible"]),
        "affected": bool(row["affected"]), "status": row["status"],
        "first_seen": row["first_seen"], "last_seen": row["last_seen"],
        "resolved_at": row["resolved_at"],
    }


def _remediation_dict(row: sqlite3.Row) -> dict:
    def _load(value):
        try:
            return json.loads(value or "{}")
        except ValueError:
            return {}
    return {
        "id": row["id"], "host_id": row["host_id"],
        "requested_by": row["requested_by"],
        "packages": _load(row["packages_json"]) if str(row["packages_json"]).startswith("[") else [],
        "status": row["status"], "before": _load(row["before_json"]),
        "after": _load(row["after_json"]), "result": _load(row["result_json"]),
        "recheck": _load(row["recheck_json"]),
        "needs_manual": bool(row["needs_manual"]),
        "created_at": row["created_at"], "started_at": row["started_at"],
        "finished_at": row["finished_at"],
    }


def list_remediations(host_id: str | None = None, limit: int = 100) -> dict:
    init_db()
    con = _connect()
    try:
        if host_id:
            if not HOST_RE.match(host_id):
                return {"ok": False, "error": "invalid_host_id"}
            rows = con.execute(
                "SELECT * FROM remediations WHERE host_id=? ORDER BY created_at DESC LIMIT ?",
                (host_id, max(1, min(limit, 200))),
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT * FROM remediations ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
    finally:
        con.close()
    return {"ok": True, "remediations": [_remediation_dict(r) for r in rows]}


def get_policy(host_id: str) -> dict:
    init_db()
    con = _connect()
    try:
        row = con.execute("SELECT * FROM policies WHERE host_id=?", (host_id,)).fetchone()
    finally:
        con.close()
    if not row:
        return {"host_id": host_id, "auto_remediate": 0, "allow_reboot": 0,
                "max_packages": 5, "updated_at": 0}
    return dict(row)


def record_notification(host_id: str, kind: str, subject: str,
                        status: str, detail: str = "") -> None:
    init_db()
    con = _connect()
    try:
        con.execute(
            "INSERT INTO notifications(ts, host_id, kind, subject, status, detail)"
            " VALUES(?,?,?,?,?,?)",
            (now_ts(), clean(host_id, 64), clean(kind, 60), clean(subject, 200),
             clean(status, 60), clean(detail, 1000)),
        )
        con.commit()
    finally:
        con.close()


def notifications(limit: int = 50, host_id: str | None = None) -> list[dict]:
    if host_id and not HOST_RE.match(str(host_id)):
        return []
    init_db()
    con = _connect()
    try:
        if host_id:
            # Filter by host in SQL *before* applying LIMIT so a burst of
            # another host's notifications can never push this host's rows out
            # of the returned window (GPT-6.2 R2 B2).
            rows = con.execute(
                "SELECT ts, host_id, kind, subject, status, detail"
                " FROM notifications WHERE host_id=? ORDER BY id DESC LIMIT ?",
                (str(host_id), max(1, min(limit, 200)))
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT ts, host_id, kind, subject, status, detail"
                " FROM notifications ORDER BY id DESC LIMIT ?", (max(1, min(limit, 200)),)
            ).fetchall()
    finally:
        con.close()
    return [dict(r) for r in rows]


def overview() -> dict:
    data = list_hosts()
    hosts = data["hosts"]
    totals = {s: 0 for s in SEVERITIES}
    for host in hosts:
        for sev, n in (host.get("counts") or {}).items():
            totals[sev] = totals.get(sev, 0) + int(n)
    return {
        "ok": True, "hosts": hosts, "totals": totals,
        "host_count": len(hosts),
        "online_count": sum(1 for h in hosts if h["online"]),
        "needs_reboot_count": sum(1 for h in hosts if h["needs_reboot"]),
        "unknown_count": sum(1 for h in hosts if h["grade"] == "UNKNOWN"),
    }
