"""VedaX v3.11 — unified vulnerability Finding model.

Why a separate module: every scanner speaks its own dialect. debsecan prints
free-form detail blocks, `pip-audit` prints JSON, Lynis prints warnings, and the
port/user probes return plain dicts. The dashboard, the phone UI and the auditor
all need the *same* row shape with an explicit status, so the normalisation
lives here and nowhere else.

Rules that this module enforces:

* A scanner that did not run is ``UNAVAILABLE``; a scanner that ran but produced
  nothing usable is ``UNKNOWN``/``STALE``. Neither may ever be rendered as
  "no vulnerabilities" — every scan therefore carries a ``coverage`` list.
* A finding is only ``VULNERABLE`` when the vulnerability source says the
  installed version is affected. Package version comparison alone is never
  enough (Debian backports security fixes without changing the upstream
  version), so the fixed version and the fix-availability flag come from
  debsecan/the tracker, not from our own guess.
* Remediability is reported, never assumed: ``remediable=True`` only when a
  fixed version exists in the authorised suite.

No I/O happens here, which is what makes the whole model unit-testable without
a host.
"""

from __future__ import annotations

import copy
import hashlib
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable, Literal, Mapping, Sequence

# --------------------------------------------------------------------------- constants

VULNERABLE = "VULNERABLE"
PATCH_AVAILABLE = "PATCH_AVAILABLE"
FIXED = "FIXED"
FALSE_POSITIVE = "FALSE_POSITIVE"
UNAVAILABLE = "UNAVAILABLE"
UNKNOWN = "UNKNOWN"
STALE = "STALE"
STATUSES = (VULNERABLE, PATCH_AVAILABLE, FIXED, FALSE_POSITIVE, UNAVAILABLE, UNKNOWN, STALE)

#: statuses that mean "we could not establish the state of this target".
UNPROVEN = frozenset({UNAVAILABLE, UNKNOWN, STALE})

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}

#: engine ids used in every scan's coverage list.
ENGINES = ("debsecan", "apt_security", "python_audit", "lynis", "config", "dns")

MAX_FINDINGS = 500

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_REMOTE_HINT = "remotely exploitable"
_FIXED_SUITE_RE = re.compile(r"fix is available for the selected suite \(([A-Za-z0-9._-]+)\)")
_FIXED_BRANCH_RE = re.compile(r"fixed on branch:\s+(\S+) (\S+)")
_FIXED_UNSTABLE_RE = re.compile(r"fixed in unstable:\s+(\S+) (\S+)")
_INSTALLED_RE = re.compile(r"installed:\s+(\S+) (\S+)")
_BUILT_FROM_RE = re.compile(r"\(built from (\S+) (\S+)\)")

#: sockets that must never be reachable from outside on a public interface.
EXPECTED_PUBLIC_PORTS = frozenset({22, 80, 443})
#: services that are normal on loopback only; a 0.0.0.0 bind is reported.
LOOPBACK_ONLY_PORTS = frozenset({5432, 6379, 3306, 27017, 9200, 11211})


# --------------------------------------------------------------------------- model


@dataclass
class Finding:
    finding_id: str
    host: str
    category: str          # package | python | node | config | exposure | account
    component: str
    status: str
    severity: str
    cve: str = ""
    version: str = ""
    fixed_version: str = ""
    source: str = ""
    evidence: str = ""
    data_updated: str = ""
    backport: str = "UNKNOWN"     # YES | NO | UNKNOWN
    affected: str = "UNKNOWN"     # YES | NO | UNKNOWN
    remediable: bool = False
    risk: str = ""
    suggested_action: str = ""
    verify_state: str = "NOT_VERIFIED"
    extra: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_id(host: str, source: str, component: str, key: str) -> str:
    raw = "%s|%s|%s|%s" % (host, source, component, key)
    return "f_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _sev(value: str) -> str:
    value = (value or "").strip().lower()
    return value if value in _SEVERITY_RANK else "unknown"


def _bump(severity: str, steps: int = 1) -> str:
    order = ["unknown", "info", "low", "medium", "high", "critical"]
    idx = order.index(severity) if severity in order else 0
    return order[min(len(order) - 1, idx + steps)]


# --------------------------------------------------------------------------- debsecan


def parse_debsecan_detail(text: str) -> list[dict[str, Any]]:
    """Parse ``debsecan --format detail`` output into one dict per advisory.

    The block layout is fixed by debsecan's own ``DetailFormatter`` (0.4.20.2):
    a header line ``CVE-ID (notes)  description`` followed by indented
    ``installed:``, ``fixed in unstable:``/``fixed on branch:`` and
    ``fix is available for the selected suite (X)`` lines. Blank lines separate
    advisories, so grouping is done on blank lines rather than on the header.
    """
    parsed: list[dict[str, Any]] = []
    for block in re.split(r"\n\s*\n", (text or "").replace("\r\n", "\n")):
        lines = [ln.rstrip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        header = lines[0].strip()
        cves = _CVE_RE.findall(header)
        if not cves:
            continue
        notes = ""
        if "(" in header and ")" in header:
            notes = header[header.index("(") + 1:header.rindex(")")]
        row: dict[str, Any] = {
            "cve": cves[0],
            "notes": notes,
            "description": header.split("  ", 1)[1].strip() if "  " in header else "",
            "package": "",
            "source_package": "",
            "version": "",
            "fixed_version": "",
            "suite_fixed": "",
            "obsolete": False,
        }
        for line in lines[1:]:
            stripped = line.strip()
            if not row["description"] and not stripped.startswith(
                    ("installed:", "fixed in", "fixed on", "fix is available",
                     "(built from", "package is obsolete")):
                # debsecan prints the advisory text as the first unlabelled
                # continuation line, not on the CVE header line.
                if len(stripped) > 20:
                    row["description"] = stripped
            m = _BUILT_FROM_RE.search(stripped)
            if m:
                row["source_package"] = m.group(1)
                continue
            m = _INSTALLED_RE.search(stripped)
            if m:
                row["package"], row["version"] = m.group(1), m.group(2)
                continue
            m = _FIXED_BRANCH_RE.search(stripped)
            if m:
                row["fixed_version"] = row["fixed_version"] or m.group(2)
                continue
            m = _FIXED_UNSTABLE_RE.search(stripped)
            if m:
                row["fixed_version"] = row["fixed_version"] or m.group(2)
                continue
            m = _FIXED_SUITE_RE.search(stripped)
            if m:
                row["suite_fixed"] = m.group(1)
                continue
            if "package is obsolete" in stripped:
                row["obsolete"] = True
        if not row["package"]:
            continue
        parsed.append(row)
    return parsed


def _debsecan_severity(notes: str) -> str:
    lowered = (notes or "").lower()
    urgency = "unknown"
    for token in ("critical", "high", "medium", "low", "unimportant"):
        if token + " urgency" in lowered:
            urgency = "low" if token == "unimportant" else token
            break
    if _REMOTE_HINT in lowered:
        urgency = _bump(urgency if urgency != "unknown" else "medium", 1)
    return _sev(urgency)


def findings_from_debsecan(host: str, text: str, *, suite: str, now_iso: str,
                           limit: int = 0) -> list[Finding]:
    """One Finding per (CVE, source package) reported by debsecan for this host.

    ``debsecan --format detail`` prints one block per *binary* package, so a
    single advisory for ``bind9`` appears three times (bind9-libs, bind9-host,
    bind9-dnsutils) and ``ffmpeg`` twice. Collapsing on the source package keeps
    the count equal to the number of independent root causes while still naming
    every affected binary in ``extra["packages"]``.

    ``limit`` defaults to 0 (no cap): the report must never silently shrink the
    real advisory set. Callers that genuinely need a page pass an explicit limit.
    """
    rows = parse_debsecan_detail(text)
    if limit and limit > 0:
        rows = rows[:limit]
    by_id: dict[str, Finding] = {}
    packages: dict[str, set[str]] = {}
    for row in rows:
        severity = _debsecan_severity(row["notes"])
        fixed_version = row["fixed_version"] or ""
        suite_fixed = bool(row["suite_fixed"])
        if suite_fixed and not fixed_version:
            # The suite has a fix but debsecan did not print its version
            # (binary/source difference). Keep the fact, not a guess.
            fixed_version = ""
        remediable = bool(suite_fixed)
        status = PATCH_AVAILABLE if remediable else VULNERABLE
        component = row["source_package"] or row["package"]
        action = ("apt-get -y --only-upgrade install %s" % component) if remediable else (
            "no fixed version in %s; apply compensating controls and track upstream" % suite)
        finding = Finding(
            finding_id=make_id(host, "debsecan:%s" % suite, component, row["cve"]),
            host=host,
            category="package",
            component=component,
            status=status,
            severity=severity,
            cve=row["cve"],
            version=row["version"],
            fixed_version=fixed_version,
            source="debsecan:%s#detail" % suite,
            evidence=(row["description"] or row["cve"])[:300],
            data_updated=now_iso,
            backport="YES" if remediable else "UNKNOWN",
            affected="YES",
            remediable=remediable,
            risk="remote" if _REMOTE_HINT in (row["notes"] or "").lower() else "local",
            suggested_action=action,
        )
        packages.setdefault(finding.finding_id, set()).add(row["package"])
        existing = by_id.get(finding.finding_id)
        if existing is None:
            by_id[finding.finding_id] = finding
        else:
            # The same (source package, CVE) can be printed once per binary
            # package with different detail; collapse upward so the surviving
            # row carries the worst severity and any real fix.
            if _SEVERITY_RANK.get(finding.severity, 0) > _SEVERITY_RANK.get(existing.severity, 0):
                existing.severity = finding.severity
            if finding.remediable and not existing.remediable:
                existing.remediable = True
                existing.status = PATCH_AVAILABLE
                existing.backport = "YES"
                existing.suggested_action = finding.suggested_action
            if finding.risk == "remote" and existing.risk != "remote":
                existing.risk = "remote"
            if not existing.fixed_version and finding.fixed_version:
                existing.fixed_version = finding.fixed_version
    for finding_id, names in packages.items():
        by_id[finding_id].extra["packages"] = sorted(names)
        if len(names) > 1:
            by_id[finding_id].extra["collapsed"] = len(names)
        target = by_id[finding_id]
        if target.remediable:
            # P4-5 Y2 (ARCH-P45-003): the suggestion must name what apt really
            # installs (the recorded binaries), not the debsecan source name —
            # "apt-get install libzstd" ends in package_not_installed.
            target.suggested_action = suggested_upgrade_action(
                target.component, target.extra["packages"])
    return list(by_id.values())


def coverage_debsecan(*, ran: bool, cve_count: int, error: str = "",
                      total: int | None = None, raw_blocks: int | None = None) -> dict[str, Any]:
    if not ran:
        return coverage_row("debsecan", UNAVAILABLE,
                            "debsecan not installed on the target; CVE association "
                            "cannot be determined", 0)
    if error:
        return coverage_row("debsecan", UNKNOWN, "debsecan run failed: %s" % error[:160], 0)
    row = coverage_row("debsecan", VULNERABLE if cve_count else STALE,
                       "debsecan reported advisories" if cve_count
                       else "debsecan ran and reported no open advisories; treated as "
                            "STALE until a second source confirms it", cve_count)
    if total is not None:
        row["findings_total"] = int(total)
    if raw_blocks is not None:
        row["raw_blocks"] = int(raw_blocks)
        if int(raw_blocks) > int(cve_count):
            # Binary-package duplicates are collapsed, not truncated: say so, so a
            # smaller number than the raw block count is never read as data loss.
            row["collapsed_binaries"] = int(raw_blocks) - int(cve_count)
            row["reason"] += "; %d advisory block(s) collapsed to %d root cause(s) by source package" % (
                raw_blocks, cve_count)
    if total is not None and total > cve_count and raw_blocks is None:
        # Only a real cap produces this branch now; kept for callers that pass
        # an explicit limit.
        row["truncated"] = True
        row["reason"] += "; returned %d of %d advisories (report cap)" % (cve_count, total)
    return row


# --------------------------------------------------------------------------- apt


def findings_from_apt_security(host: str, *, security_packages: Sequence[str],
                               upgradable: Sequence[str], status: str,
                               now_iso: str) -> list[Finding]:
    """Security-pocket updates that are available but not yet installed."""
    out: list[Finding] = []
    if status not in ("OK",):
        return out
    for name in sorted(set(security_packages)):
        out.append(Finding(
            finding_id=make_id(host, "apt_security", name, "upgradable"),
            host=host,
            category="package",
            component=name,
            status=PATCH_AVAILABLE,
            severity="medium",
            source="apt-cache policy#-security",
            evidence="pending upgrade from a Debian -security pocket",
            data_updated=now_iso,
            backport="YES",
            affected="UNKNOWN",
            remediable=True,
            risk="unknown",
            suggested_action="apt-get -y --only-upgrade install %s" % name,
        ))
    return out


def findings_from_apt_list(host: str, entries: Sequence[Mapping[str, Any]], *,
                           now_iso: str) -> list[Finding]:
    """Security-pocket upgrades taken straight from ``apt list --upgradable``.

    The ``suite`` label on each line (``libheif1/oldstable-security``) is the
    authoritative source attribution, so this needs no ``apt-cache policy`` call
    — which used to blow the executor output cap and silently drop every
    finding with it.
    """
    out: list[Finding] = []
    for entry in entries:
        suite = str(entry.get("suite") or "")
        if "-security" not in suite:
            continue
        name = str(entry.get("package") or "")
        if not name:
            continue
        candidate = str(entry.get("candidate") or "")
        installed = str(entry.get("installed") or "")
        arch = str(entry.get("arch") or "").strip()
        out.append(Finding(
            finding_id=make_id(host, "apt_security", name, "upgradable"),
            host=host,
            category="package",
            component=name,
            status=PATCH_AVAILABLE,
            severity="medium",
            version=installed,
            fixed_version=candidate,
            source="apt list --upgradable#%s" % suite,
            evidence="security update available: %s %s -> %s (%s)" % (
                name, installed or "?", candidate or "?", suite),
            data_updated=now_iso,
            backport="YES",
            affected="YES",
            remediable=True,
            risk="unknown",
            # The architecture apt resolved for this candidate. Without it the
            # rescan could not tell `zlib1g` (finding) from `zlib1g:amd64`
            # (installed) and reported a real fix as unverified.
            extra={"arch": arch} if arch else {},
            suggested_action="apt-get -y --only-upgrade install %s" % name,
        ))
    return out


def coverage_apt(*, ran: bool, status: str, upgradable: int, error: str = "") -> dict[str, Any]:
    if not ran:
        return coverage_row("apt_security", UNAVAILABLE,
                            "apt metadata could not be read on the target", 0)
    if error:
        return coverage_row("apt_security", UNKNOWN, error[:160], 0)
    if status != "OK":
        return coverage_row("apt_security", UNKNOWN,
                            "security-pocket attribution unavailable", upgradable)
    return coverage_row("apt_security", PATCH_AVAILABLE if upgradable else FIXED,
                        "%d upgradable package(s)" % upgradable, upgradable)


# --------------------------------------------------------------------------- pip-audit


def findings_from_python_audit(host: str, payload: Mapping[str, Any], *,
                               now_iso: str) -> list[Finding]:
    """Normalise ``pip-audit --format json`` output.

    pip-audit emits ``{"dependencies": [{"name","version","vulns":[{"id",...}]}]}``
    (and a bare list in older versions). Anything else is ignored rather than
    guessed at, so a schema change shows up as missing findings, not fake ones.
    """
    deps: Any
    if isinstance(payload, Mapping):
        deps = payload.get("dependencies")
    else:
        deps = payload
    if not isinstance(deps, list):
        return []
    out: list[Finding] = []
    by_id: dict[str, Finding] = {}
    for dep in deps:
        if not isinstance(dep, Mapping):
            continue
        name = str(dep.get("name") or "")
        version = str(dep.get("version") or "")
        for vuln in dep.get("vulns") or []:
            if not isinstance(vuln, Mapping):
                continue
            vid = str(vuln.get("id") or "")
            fixes = [str(f) for f in (vuln.get("fix_versions") or []) if f]
            severity = "high" if vid.startswith("CVE-") else "medium"
            finding = Finding(
                finding_id=make_id(host, "pip-audit", name, vid),
                host=host,
                category="python",
                component=name,
                status=PATCH_AVAILABLE if fixes else VULNERABLE,
                severity=severity,
                cve=vid if vid.startswith("CVE-") else "",
                version=version,
                fixed_version=fixes[0] if fixes else "",
                source="pip-audit",
                evidence=str(vuln.get("description") or vid)[:300],
                data_updated=now_iso,
                backport="UNKNOWN",
                affected="YES",
                remediable=bool(fixes),
                risk="unknown",
                suggested_action=("pip install -U %s==%s" % (name, fixes[0])) if fixes
                else "no fixed release published; track upstream",
                extra={"advisory": vid} if not vid.startswith("CVE-") else {},
            )
            # pip-audit 2.x repeats an advisory once per alias (measured: the same
            # PYSEC id twice for one dependency), so collapse identical ids.
            existing = by_id.get(finding.finding_id)
            if existing is None:
                by_id[finding.finding_id] = finding
                out.append(finding)
            else:
                for fix in (fixes or []):
                    if fix and fix not in existing.extra.setdefault("fix_versions", []):
                        existing.extra["fix_versions"].append(fix)
                if not existing.fixed_version and fixes:
                    existing.fixed_version = fixes[0]
                    existing.remediable = True
                    existing.status = PATCH_AVAILABLE
    return out


def coverage_python(*, ran: bool, count: int, error: str = "") -> dict[str, Any]:
    if not ran:
        return coverage_row("python_audit", UNAVAILABLE,
                            "pip-audit not installed in the audit venv on the target", 0)
    if error:
        return coverage_row("python_audit", UNKNOWN, error[:160], 0)
    return coverage_row("python_audit", VULNERABLE if count else FIXED,
                        "%d advisory(ies) on installed Python packages" % count, count)


# --------------------------------------------------------------------------- lynis


_LYNIS_WARN_RE = re.compile(r"^\s*(?:!\s*)?(?:\[WARNING\]|Warning:|WARNING:)\s*(.+)$")
_LYNIS_SUGGEST_RE = re.compile(r"^\s*\*\s*(.+)$")
#: Lynis prints its own runtime notes with the same "!" marker; they are not
#: findings (measured: "! Test DEB-0001 had a long execution: 11.6 seconds").
_LYNIS_NOISE = ("had a long execution", "tests performed", "hardening index")


def findings_from_lynis(host: str, text: str, *, now_iso: str,
                        limit: int = 60) -> list[Finding]:
    """Lynis warnings/suggestions become configuration findings.

    Lynis is a hardening auditor, not a CVE scanner: these rows are ``VULNERABLE``
    for the *configuration* they name but are never auto-remediable, because the
    safe fix is a reviewed configuration change, not a package upgrade.
    """
    out: list[Finding] = []
    seen: set[str] = set()
    for line in (text or "").replace("\r\n", "\n").splitlines():
        m = _LYNIS_WARN_RE.match(line) or _LYNIS_SUGGEST_RE.match(line)
        if not m:
            continue
        text_value = re.sub(r"\s+", " ", m.group(1)).strip()
        if len(text_value) < 8 or text_value in seen:
            continue
        if any(noise in text_value.lower() for noise in _LYNIS_NOISE):
            continue
        seen.add(text_value)
        if len(out) >= limit:
            break
        hard = "WARNING" in line.upper()
        out.append(Finding(
            finding_id=make_id(host, "lynis", "config", text_value[:120]),
            host=host,
            category="config",
            component="system-hardening",
            status=VULNERABLE,
            severity="medium" if hard else "low",
            source="lynis:audit-system",
            evidence=text_value[:300],
            data_updated=now_iso,
            backport="NO",
            affected="UNKNOWN",
            remediable=False,
            risk="local",
            suggested_action="review the Lynis suggestion and change the configuration "
                             "through a reviewed runbook; never auto-applied",
        ))
    return out


def coverage_lynis(*, ran: bool, count: int, error: str = "") -> dict[str, Any]:
    if not ran:
        return coverage_row("lynis", UNAVAILABLE, "Lynis not installed on the target", 0)
    if error:
        return coverage_row("lynis", UNKNOWN, error[:160], 0)
    return coverage_row("lynis", VULNERABLE if count else STALE,
                        "%d hardening warning(s)" % count, count)


# --------------------------------------------------------------------------- config


_LOOPBACK_ADDRS = frozenset({"127.0.0.1", "::1", "localhost"})


def _is_loopback(addr: str) -> bool:
    # ``ss`` prints IPv6 literals in brackets ("[::1]"): strip them so the raw
    # socket address and the dict form agree.
    value = (addr or "").strip().strip("[]")
    return value in _LOOPBACK_ADDRS or value.startswith("127.")


def findings_from_ports(host: str, listeners: Sequence[Any], *,
                        now_iso: str) -> list[Finding]:
    """Ports bound beyond loopback that are not in the expected public set.

    Accepts either listener dicts (``{addr, port}``) or bare ints. With dicts the
    bind address decides: a service listening on 127.0.0.1 is not an exposure and
    must not be reported as one (that was a real false positive on the test VM).
    Bare ints keep the older behaviour for callers that only parsed the port.
    """
    out: list[Finding] = []
    seen: set[int] = set()
    for item in listeners:
        if isinstance(item, Mapping):
            try:
                port = int(item.get("port") or 0)
            except (TypeError, ValueError):
                continue
            addr = str(item.get("addr") or "")
            if _is_loopback(addr):
                continue
        else:
            try:
                port = int(item)
            except (TypeError, ValueError):
                continue
            addr = ""
        if port <= 0 or port in seen:
            continue
        seen.add(port)
        if port in EXPECTED_PUBLIC_PORTS:
            continue
        severity = "high" if port in LOOPBACK_ONLY_PORTS else "medium"
        out.append(Finding(
            finding_id=make_id(host, "exposure", "port:%d" % port, "listen"),
            host=host,
            category="exposure",
            component="tcp/%d" % port,
            status=VULNERABLE,
            severity=severity,
            source="ss -ltnp",
            evidence="port %d is listening on %s, outside the expected public set %s"
                     % (port, addr or "0.0.0.0", sorted(EXPECTED_PUBLIC_PORTS)),
            data_updated=now_iso,
            backport="NO",
            affected="YES",
            remediable=False,
            risk="network",
            suggested_action="bind %d to loopback or block it in the firewall "
                             "through a reviewed runbook" % port,
        ))
    return out


#: accounts that must never have a login shell on these hosts.
FORBIDDEN_LOGIN = frozenset({"root", "daemon", "bin", "sys", "sync", "games", "man",
                             "lp", "mail", "news", "uucp", "proxy", "www-data",
                             "backup", "list", "irc", "nobody"})


def findings_from_passwd(host: str, passwd_text: str, *, now_iso: str) -> list[Finding]:
    """Accounts with an interactive shell that are not expected to have one.

    ``root`` is special: Debian's default SSH policy is what decides whether root
    login is allowed, and that file is hard-denied to the agent by design. So the
    row is reported as ``UNKNOWN`` with the reason, never as a false "root login
    is enabled".
    """
    out: list[Finding] = []
    for line in (passwd_text or "").splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _pw, _uid, _gid, _gecos, _home, shell = parts[:7]
        if shell.rstrip().endswith(("/nologin", "/false", "/sync")):
            continue
        if name == "root":
            out.append(Finding(
                finding_id=make_id(host, "account", "root", "ssh-policy"),
                host=host,
                category="account",
                component="root",
                status=UNKNOWN,
                severity="medium",
                source="getent passwd",
                evidence="root has a login shell; SSH root login policy lives in "
                         "/etc/ssh/sshd_config, which the agent may not read",
                data_updated=now_iso,
                backport="NO",
                affected="UNKNOWN",
                remediable=False,
                risk="network",
                suggested_action="verify PermitRootLogin=no through a manual review "
                                 "runbook; the agent cannot read sshd_config",
            ))
            continue
        if name in FORBIDDEN_LOGIN:
            out.append(Finding(
                finding_id=make_id(host, "account", name, "interactive-shell"),
                host=host,
                category="account",
                component=name,
                status=VULNERABLE,
                severity="low",
                source="getent passwd",
                evidence="service account %s has shell %s" % (name, shell),
                data_updated=now_iso,
                backport="NO",
                affected="YES",
                remediable=False,
                risk="local",
                suggested_action="set the shell to /usr/sbin/nologin via a reviewed runbook",
            ))
    return out


def coverage_config(*, ran: bool, error: str = "", count: int = 0) -> dict[str, Any]:
    if not ran:
        return coverage_row("config", UNAVAILABLE, "host probes did not run", 0)
    if error:
        return coverage_row("config", UNKNOWN, error[:160], 0)
    return coverage_row("config", VULNERABLE if count else FIXED,
                        "port/account configuration checks ran", count)


# --------------------------------------------------------------------------- coverage


def coverage_row(engine: str, status: str, reason: str, count: int) -> dict[str, Any]:
    return {"engine": engine, "status": status, "reason": reason, "findings": int(count)}


def clean_coverage(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Assign the honest status to each engine row (no row means UNAVAILABLE)."""
    by_engine = {str(r.get("engine")): dict(r) for r in rows if r.get("engine")}
    out: list[dict[str, Any]] = []
    for engine in ENGINES:
        row = by_engine.get(engine)
        if row is None:
            out.append(coverage_row(engine, UNAVAILABLE,
                                    "engine was not exercised in this scan", 0))
            continue
        if row.get("status") not in STATUSES:
            row["status"] = UNKNOWN
        out.append(row)
    return out


def unproven_engines(coverage: Sequence[Mapping[str, Any]]) -> list[str]:
    return [str(r["engine"]) for r in coverage if r.get("status") in UNPROVEN]


# --------------------------------------------------------------------------- summary


def rank(findings: Sequence[Finding]) -> list[Finding]:
    """Severity first, then remediable, then host/component for a stable order."""
    return sorted(
        findings,
        key=lambda f: (-_SEVERITY_RANK.get(f.severity, 0), not f.remediable,
                       f.host, f.component, f.cve),
    )


def business_view(findings: Sequence[Finding], coverage: Sequence[Mapping[str, Any]] = (), *,
                  level: str = "P0", budget_exhausted: bool = False) -> dict[str, Any]:
    """The counts a person needs to decide what to do, not raw finding totals.

    §13 of the P0 brief: "351 problems, all manual" is not an answer. Every
    bucket here has a reason code, so the phone can say *why* something is not
    auto-fixable instead of collapsing everything into 人工处理.
    """
    classification = {}
    for f in findings:
        classification[f.extra.get("classification") or "UNCLASSIFIED"] = (
            classification.get(f.extra.get("classification") or "UNCLASSIFIED", 0) + 1)

    by_reason: dict[str, int] = {}
    for f in findings:
        if f.remediable:
            key = "fixable"
        elif f.status in (FIXED, FALSE_POSITIVE) or f.affected == "NO":
            key = "not_vulnerable"
        elif f.category == "package" and f.extra.get("classification") == "NO_FIX_AVAILABLE":
            key = "no_patch_in_release"
        elif f.category == "package" and f.extra.get("classification") == "UNVERIFIED":
            key = "not_verified"
        elif f.category == "exposure":
            key = "exposure_review"
        elif f.category == "config":
            key = "hardening_only"
        elif f.status == UNKNOWN:
            key = "not_verified"
        else:
            key = "manual_required"
        by_reason[key] = by_reason.get(key, 0) + 1

    unproven = unproven_engines(list(coverage)) if coverage else []
    missing_capability = [e for e in unproven if e in ("python_audit", "lynis")]
    incomplete = bool(budget_exhausted or unproven)
    return {
        "total_findings": len(findings),
        "root_causes": len({(f.host, f.component, f.cve or f.finding_id) for f in findings}),
        "fixable": sum(1 for f in findings if f.remediable),
        "needs_confirmation": sum(1 for f in findings if f.remediable
                                  and level.upper() not in ("P2", "P3")),
        "no_patch_in_release": by_reason.get("no_patch_in_release", 0),
        "not_verified": by_reason.get("not_verified", 0),
        "not_vulnerable": by_reason.get("not_vulnerable", 0),
        "exposure_review": by_reason.get("exposure_review", 0),
        "hardening_only": by_reason.get("hardening_only", 0),
        "manual_required": by_reason.get("manual_required", 0),
        "missing_capability": missing_capability,
        "scanner_incomplete": incomplete,
        "classification": classification,
        "reason": ("scan incomplete: %s" % ",".join(unproven)) if incomplete else
                  ("%d fixable, %d without a patch in this release" % (
                      sum(1 for f in findings if f.remediable),
                      by_reason.get("no_patch_in_release", 0))),
    }


def summarize(findings: Sequence[Finding]) -> dict[str, Any]:
    by_status: dict[str, int] = {s: 0 for s in STATUSES}
    by_severity: dict[str, int] = {s: 0 for s in SEVERITIES}
    for f in findings:
        by_status[f.status] = by_status.get(f.status, 0) + 1
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    return {
        "total": len(findings),
        "by_status": by_status,
        "by_severity": by_severity,
        "remediable": sum(1 for f in findings if f.remediable),
        "needs_review": sum(1 for f in findings if not f.remediable),
        "open_vulnerabilities": sum(1 for f in findings if f.status in (VULNERABLE, PATCH_AVAILABLE)),
        # Explicit buckets so the dashboard and the JSON agree on what "active"
        # means instead of re-deriving it from by_status on the client.
        "active": sum(1 for f in findings
                      if f.status in (VULNERABLE, PATCH_AVAILABLE, UNKNOWN)),
        "unknown": by_status.get(UNKNOWN, 0),
        "fixed": by_status.get(FIXED, 0),
        "false_positive": by_status.get(FALSE_POSITIVE, 0),
    }


# --------------------------------------------------------------------------- plan


AUTO = "auto"
APPROVAL = "approval"
MANUAL = "manual"


def suggested_upgrade_action(component: str, packages: Any) -> str:
    """Shared upgrade suggestion naming the *binary* targets (P4-5 Y2).

    debsecan reports the source package while apt installs binaries; with one
    recorded binary the command names it, with several it lists every binary
    the source maps to (never the source name, which apt cannot resolve).
    """
    names = [str(p) for p in (packages or ()) if str(p)]
    if not names:
        return "apt-get -y --only-upgrade install %s" % component
    return "apt-get -y --only-upgrade install %s" % " ".join(names)


def plan_binding_digest(entries: Iterable[Mapping[str, Any]]) -> str:
    """Stable digest of the package identities an OWNER confirmation displayed.

    P4-5 Y2 / SEC-P45-02: persisted in ``ops_plan_confirmations`` when the plan
    is displayed (``plan_token``), verified before creating an ``ot_`` grant or
    campaign, and carried onto the grant and campaign state for worker-side
    ``_plan_binding_drift`` verification. Covers exactly the substantive
    identity — package name, target version and the finding ids behind it — so
    ordering and wording drift can never look like a changed plan.
    """
    rows = sorted(
        "%s\x1f%s\x1f%s" % (
            str(entry.get("package") or ""),
            str(entry.get("fixed_version") or ""),
            ",".join(sorted(str(fid) for fid in (entry.get("finding_ids") or ())
                             if str(fid))),
        )
        for entry in (entries or ()) if isinstance(entry, Mapping))
    return hashlib.sha256("\x1e".join(rows).encode("utf-8")).hexdigest()


def package_backup_ref(package: str, version: str) -> dict[str, Any]:
    """Shared P4 §5B backup declaration (M2/N1: one constructor, one note text).

    An apt upgrade is reverted by reinstalling the exact previous .deb, so the
    "backup" is that version reference, not a file artifact; the applier still
    proves the downgrade path with ``apt-get -s --allow-downgrades`` before
    writing. Every plan builder (``vedax_ops_tools.build_remediation_plan``,
    ``vedax_ops_remediation._build_plan`` and this snapshot-level plan) must
    declare the identical shape.
    """
    return {
        "method": "apt_downgrade_point",
        "package": str(package),
        "version": str(version),
        "path": "",
        "note": ("no file artifact: reinstall the exact pre-change version with "
                 "apt-get -y --allow-downgrades"),
    }


def package_verification(finding_ids: Any, fixed_version: str, *,
                         baseline_scan_id: str = "") -> dict[str, Any]:
    """Shared P4 §5B verification declaration (rescan-delta contract)."""
    return {
        "method": "rescan_delta",
        "baseline_scan_id": str(baseline_scan_id or ""),
        "finding_ids": [str(f) for f in (finding_ids or ()) if str(f)],
        "expected_fixed_version": str(fixed_version or ""),
        "health_gate": "failed_units_not_increased",
        "success_criteria": "rescan delta moves every finding id to fixed",
    }


def remediation_plan(findings: Sequence[Finding], *, level: str = "P0",
                     max_auto: int = 20, max_approval: int = 50,
                     max_manual: int = 50, scan_id: str = "") -> dict[str, Any]:
    """Group findings into what a scope could actually do, highest risk first.

    ``AUTO`` is only ever claimed for package upgrades with a known fixed version
    in the authorised suite *and* a P2 scope. Anything that needs a config edit,
    an SSH change or a firewall change is ``APPROVAL``/``MANUAL`` — the point of
    the L0–L3 model is that the agent does not widen its own privilege.

    Each list is capped so a host with a thousand advisories cannot blow up the
    report; the caps are reported, never silently applied.
    """
    ranked = rank(findings)
    auto: list[dict[str, Any]] = []
    approval: list[dict[str, Any]] = []
    manual: list[dict[str, Any]] = []
    totals = {"auto": 0, "approval": 0, "manual": 0}
    # One upgrade fixes every CVE of that package: group remediable package rows
    # by (host, component) so "6 findings" never becomes "6 upgrades".
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for f in ranked:
        if f.category in ("package", "python") and f.remediable:
            # debsecan names the *source* package (libheif) while apt installs the
            # binary (libheif1); prefer the binary name so one upgrade is one
            # action instead of two rows for the same transaction.
            packages = f.extra.get("packages") or []
            target = packages[0] if len(packages) == 1 else f.component
            key = (f.host, target)
            group = grouped.get(key)
            if group is None:
                group = {"host": f.host, "component": target, "cves": [],
                         "severity": f.severity, "status": f.status,
                         "fixed_version": f.fixed_version, "action": f.suggested_action,
                         "version": f.version, "finding_ids": []}
                grouped[key] = group
                order.append(key)
            if f.cve and f.cve not in group["cves"]:
                group["cves"].append(f.cve)
            group["finding_ids"].append(f.finding_id)
            if _SEVERITY_RANK.get(f.severity, 0) > _SEVERITY_RANK.get(group["severity"], 0):
                group["severity"] = f.severity
            if not group["fixed_version"] and f.fixed_version:
                group["fixed_version"] = f.fixed_version
            if not group.get("version") and f.version:
                group["version"] = f.version
            continue
        if f.status in (VULNERABLE, PATCH_AVAILABLE):
            totals["manual"] += 1
            if len(manual) < max_manual:
                manual.append({"finding_id": f.finding_id, "host": f.host,
                               "component": f.component, "cve": f.cve,
                               "severity": f.severity, "status": f.status,
                               "fixed_version": f.fixed_version,
                               "action": f.suggested_action,
                               # M2 (G4): every plan row declares its recovery
                               # point and verification method; a manual row
                               # honestly declares "not applicable".
                               "backup_ref": {"method": "not_applicable"},
                               "verification": {"method": "not_applicable",
                                                "baseline_scan_id": str(scan_id or "")}})
    for key in order:
        group = grouped[key]
        group["findings"] = len(group["finding_ids"])
        # M2 (G4): the snapshot-level plan declares the same backup/verification
        # contract as the executable planners (additive keys only).
        group["backup_ref"] = package_backup_ref(group["component"],
                                                 group.get("version") or "")
        group["verification"] = package_verification(
            group["finding_ids"], group["fixed_version"],
            baseline_scan_id=scan_id)
        if level.upper() in ("P2", "P3"):
            totals["auto"] += 1
            if len(auto) < max_auto:
                auto.append(group)
        else:
            totals["approval"] += 1
            if len(approval) < max_approval:
                approval.append(group)
    return {
        "level": level.upper(),
        "auto": auto,
        "approval": approval,
        "manual": manual,
        "counts": totals,
        "returned": {"auto": len(auto), "approval": len(approval), "manual": len(manual)},
        "truncated": {"auto": totals["auto"] > len(auto),
                      "approval": totals["approval"] > len(approval),
                      "manual": totals["manual"] > len(manual)},
        "auto_allowed": level.upper() in ("P2", "P3"),
        "note": ("AUTO entries still run through the existing task queue, per-package "
                 "--only-upgrade, with backup and post-checks; they are not free-form shell"),
    }


# --------------------------------------------------------------------------- rescan


def _rejected_match(pkg: str, rejected: Sequence[str] | None, *,
                    pkg_arch: str = "") -> bool:
    """Whether a status probe explicitly rejected an instance of ``pkg``.

    ``rejected`` only holds instances the status probe actually saw but could
    not confirm ``install ok installed`` (half-configured, config-files, or a
    failed/truncated status query). Such a rejection outranks a version-only bulk
    map, which carries no install status. An explicit architecture only matches
    its own rejection; a bare key (single-instance, non-Multi-Arch package) is a
    rejection of the only instance and blocks any claim.
    """
    base, explicit = _split_pkg_key(pkg)
    want = explicit or str(pkg_arch or "").strip()
    for key in rejected or ():
        rbase, rarch = _split_pkg_key(str(key))
        if rbase != base:
            continue
        if want and rarch and rarch != want:
            continue
        return True
    return False


#: A Debian architecture name as it may appear after ``pkg:`` in a dpkg key.
_VALID_ARCH_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")

ArchState = Literal["confirmed_concrete", "confirmed_all", "unknown"]
InstallStatus = Literal["installed_ok", "unconfirmed", "rejected", "conflict", "unprobed"]
EvidenceSource = Literal["bulk", "exact", "merged"]
CompletenessLevel = Literal["complete", "partial", "target_only"]
ConfidenceLevel = Literal["high", "medium", "low", "none"]
QueryScope = Literal["FULL_BASE", "SPECIFIC_ARCH", "UNKNOWN_SCOPE"]


@dataclass(frozen=True)
class ProbeCoverage:
    """Explicit scope and observation outcome of targeted ``dpkg-query`` probes for one ``base``."""

    base: str
    scope: QueryScope = "UNKNOWN_SCOPE"
    requested_arches: tuple[str, ...] = ()
    w_ok: bool = False
    w_truncated: bool = False
    w_failed: bool = False
    w_complete_enum: bool = False
    discovered_keys: tuple[str, ...] = ()
    s_ok: bool = False
    s_truncated: bool = False
    s_failed: bool = False
    confirmed_keys: tuple[str, ...] = ()
    rejected_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class PackageEvidence:
    """Normalized evidence record for one installed/observed package instance."""

    base: str
    arch: str
    arch_state: ArchState
    version: str
    install_status: InstallStatus
    source: EvidenceSource
    completeness: CompletenessLevel
    confidence: ConfidenceLevel
    detail: str = ""
    raw_keys: tuple[str, ...] = ()


# Alias matching the design document naming.
PackageInstanceEvidence = PackageEvidence


@dataclass(frozen=True)
class PackageEvidenceGroup:
    """All normalized package instances and group-level state for one ``base``."""

    base: str
    instances: tuple[PackageEvidence, ...]
    bulk_complete: bool
    exact_enumerated: bool
    bare_rejected: bool
    group_conflict: bool
    conflict_reasons: tuple[str, ...] = ()
    probe_scope: QueryScope = "UNKNOWN_SCOPE"
    probe_coverage: ProbeCoverage | None = None
    bare_probe_budget_excluded: bool = False


@dataclass(frozen=True)
class ProofDecision:
    """Deterministic proof verdict for one ``(base, want_arch, fixed_version)``."""

    proved: bool
    reason: str
    matched: tuple[PackageEvidence, ...] = ()


@dataclass
class _EvidenceBucket:
    bulk_concrete: dict[str, str] = field(default_factory=dict)
    bulk_concrete_conflicts: set[str] = field(default_factory=set)
    bulk_all: str | None = None
    bulk_all_conflict: bool = False
    bulk_bare: str | None = None
    bulk_bare_conflict: bool = False
    exact_concrete: dict[str, str] = field(default_factory=dict)
    exact_concrete_conflicts: set[str] = field(default_factory=set)
    exact_all: str | None = None
    exact_all_conflict: bool = False
    exact_bare: str | None = None
    exact_bare_conflict: bool = False
    rej_concrete: set[str] = field(default_factory=set)
    rej_all: bool = False
    rej_bare: bool = False


def _split_pkg_key(key: str) -> tuple[str, str]:
    """Split ``pkg[:arch]`` only for a real Debian arch suffix.

    ``zlib1g:amd64`` -> ``("zlib1g", "amd64")``; ``zlib1g:evil/bad`` and
    ``zlib1g-dev`` stay unqualified so a prefix or garbage suffix can never be
    mistaken for the package itself.
    """
    text = str(key or "").strip()
    if ":" not in text:
        return text, ""
    base, arch = text.split(":", 1)
    if base and _VALID_ARCH_RE.fullmatch(arch):
        return base, arch
    return text, ""


def _parse_key_identity(key: str) -> tuple[str, str, ArchState]:
    """Classify a raw dpkg key into ``(base, arch, arch_state)``."""
    base, suffix = _split_pkg_key(key)
    if not suffix:
        return base, "", "unknown"
    if suffix == "all":
        return base, "all", "confirmed_all"
    return base, suffix, "confirmed_concrete"


def _collect_evidence_buckets(
    after_packages: Mapping[str, str] | None,
    exact_packages: Mapping[str, str] | None,
    exact_rejected: Sequence[str] | None,
) -> dict[str, _EvidenceBucket]:
    """Group raw bulk, exact, and rejected entries by normalized base name."""
    buckets: dict[str, _EvidenceBucket] = {}

    def _bucket(base: str) -> _EvidenceBucket:
        b = buckets.get(base)
        if b is None:
            b = _EvidenceBucket()
            buckets[base] = b
        return b

    for raw_key, raw_ver in (after_packages or {}).items():
        ver = str(raw_ver or "").strip()
        if not ver:
            continue
        base, arch, state = _parse_key_identity(str(raw_key))
        if not base:
            continue
        b = _bucket(base)
        if state == "confirmed_concrete":
            prev = b.bulk_concrete.get(arch)
            if prev is not None and prev != ver:
                b.bulk_concrete_conflicts.add(arch)
            else:
                b.bulk_concrete[arch] = ver
        elif state == "confirmed_all":
            if b.bulk_all is not None and b.bulk_all != ver:
                b.bulk_all_conflict = True
            else:
                b.bulk_all = ver
        else:
            if b.bulk_bare is not None and b.bulk_bare != ver:
                b.bulk_bare_conflict = True
            else:
                b.bulk_bare = ver

    for raw_key, raw_ver in (exact_packages or {}).items():
        ver = str(raw_ver or "").strip()
        if not ver:
            continue
        base, arch, state = _parse_key_identity(str(raw_key))
        if not base:
            continue
        b = _bucket(base)
        if state == "confirmed_concrete":
            prev = b.exact_concrete.get(arch)
            if prev is not None and prev != ver:
                b.exact_concrete_conflicts.add(arch)
            else:
                b.exact_concrete[arch] = ver
        elif state == "confirmed_all":
            if b.exact_all is not None and b.exact_all != ver:
                b.exact_all_conflict = True
            else:
                b.exact_all = ver
        else:
            if b.exact_bare is not None and b.exact_bare != ver:
                b.exact_bare_conflict = True
            else:
                b.exact_bare = ver

    for raw_key in exact_rejected or ():
        base, arch, state = _parse_key_identity(str(raw_key))
        if not base:
            continue
        b = _bucket(base)
        if state == "confirmed_concrete":
            b.rej_concrete.add(arch)
        elif state == "confirmed_all":
            b.rej_all = True
        else:
            b.rej_bare = True

    return buckets


def normalize_package_evidence(
    *,
    after_packages: Mapping[str, str] | None = None,
    packages_complete: bool = True,
    exact_packages: Mapping[str, str] | None = None,
    exact_rejected: Sequence[str] | None = None,
    exact_enumerated: Sequence[str] | None = None,
    exact_probe_coverage: Mapping[str, ProbeCoverage] | None = None,
    exact_unprobed: Sequence[str] | None = None,
) -> dict[str, PackageEvidenceGroup]:
    """Normalize bulk, exact, rejected, enumerated, and coverage evidence once per rescan.

    All cross-source conflict detection, bare-key alias binding, explicit
    rejection precedence, and probe-coverage invalidation happen here so
    ``evaluate_package_proof`` stays a pure lookup and rule evaluation over
    typed instances.

    ``exact_unprobed`` names targets (base names or ``base:arch`` keys) that
    were eligible for a targeted probe but were never executed because the
    per-rescan query budget was exhausted. A version-only bulk row cannot
    confirm the install state for those targets, so any matching ``unconfirmed``
    instance (or missing targeted identity when not covered by a ``FULL_BASE``
    probe) is demoted/recorded as ``install_status="unprobed"`` and fails
    closed in P7 — an unprobed target must never be reported FIXED just because
    an unrelated bulk row shows a version at or above the fixed bound.
    """
    enum_set = {str(b).strip() for b in (exact_enumerated or ()) if str(b).strip()}
    unprobed_bare: set[str] = set()
    unprobed_concrete: dict[str, set[str]] = {}
    unprobed_all: set[str] = set()
    for raw_unp in exact_unprobed or ():
        ubase, uarch, ustate = _parse_key_identity(str(raw_unp))
        if not ubase:
            continue
        if ustate == "confirmed_concrete":
            unprobed_concrete.setdefault(ubase, set()).add(uarch)
        elif ustate == "confirmed_all":
            unprobed_all.add(ubase)
        else:
            unprobed_bare.add(ubase)
    unprobed_bases = unprobed_bare | set(unprobed_concrete) | unprobed_all
    cov_by_base: dict[str, ProbeCoverage] = {}
    for raw_base, cov_obj in (exact_probe_coverage or {}).items():
        bkey = str(raw_base or "").strip()
        if bkey and cov_obj is not None:
            cov_by_base[bkey] = cov_obj
    buckets = _collect_evidence_buckets(after_packages, exact_packages, exact_rejected)
    groups: dict[str, PackageEvidenceGroup] = {}

    for base in sorted(set(buckets) | set(cov_by_base) | unprobed_bases):
        b = buckets.get(base) or _EvidenceBucket()
        cov = cov_by_base.get(base)
        instances: dict[tuple[ArchState, str], PackageEvidence] = {}
        reasons: list[str] = []
        group_conflict = False
        if cov is not None:
            probe_scope: QueryScope = cov.scope
            req_arches = {
                str(a).strip()
                for a in (cov.requested_arches or ())
                if str(a).strip()
            }
            full_base_probe = (cov.scope == "FULL_BASE")
            specific_arch_probe = (cov.scope == "SPECIFIC_ARCH" and bool(req_arches))
            unknown_scope_probe = (
                cov.scope == "UNKNOWN_SCOPE"
                or (cov.scope == "SPECIFIC_ARCH" and not req_arches)
            )
            is_enum = (
                base in enum_set
                and full_base_probe
                and cov.w_complete_enum
                and not cov.w_truncated
                and not cov.w_failed
                and cov.s_ok
                and not cov.s_truncated
                and not cov.s_failed
            )
            if full_base_probe and not cov.w_complete_enum and (cov.w_failed or cov.w_truncated):
                group_conflict = True
                reasons.append("probe_full_base_failed_or_truncated:%s" % base)
            if (full_base_probe or unknown_scope_probe) and (cov.s_failed or cov.s_truncated):
                group_conflict = True
                reasons.append("probe_status_failed_or_truncated:%s" % base)
            if unknown_scope_probe and (cov.w_failed or cov.w_truncated):
                group_conflict = True
                reasons.append("probe_unknown_scope_failed_or_truncated:%s" % base)
        else:
            is_enum = base in enum_set
            probe_scope = "FULL_BASE" if is_enum else "UNKNOWN_SCOPE"
            req_arches = set()
            full_base_probe = False
            specific_arch_probe = False
            unknown_scope_probe = False
        comp: CompletenessLevel = "complete" if (packages_complete or is_enum) else "partial"

        # 1. Merge concrete architectures by exact (confirmed_concrete, arch) identity.
        req_concrete = {
            a for a in req_arches
            if a != "all" and _VALID_ARCH_RE.fullmatch(a)
        }
        all_concrete = sorted(
            set(b.bulk_concrete)
            | set(b.exact_concrete)
            | b.rej_concrete
            | b.bulk_concrete_conflicts
            | b.exact_concrete_conflicts
            | req_concrete
        )
        for arch in all_concrete:
            qkey = "%s:%s" % (base, arch)
            bv = b.bulk_concrete.get(arch)
            ev = b.exact_concrete.get(arch)
            if arch in b.rej_concrete:
                instances[("confirmed_concrete", arch)] = PackageEvidence(
                    base=base, arch=arch, arch_state="confirmed_concrete",
                    version="", install_status="rejected", source="exact",
                    completeness="target_only", confidence="none",
                    detail="exact_rejected", raw_keys=(qkey,),
                )
            elif arch in b.bulk_concrete_conflicts or arch in b.exact_concrete_conflicts:
                reasons.append("intra_source_version_conflict:%s" % qkey)
                instances[("confirmed_concrete", arch)] = PackageEvidence(
                    base=base, arch=arch, arch_state="confirmed_concrete",
                    version="", install_status="conflict",
                    source="exact" if arch in b.exact_concrete_conflicts else "bulk",
                    completeness=comp, confidence="none",
                    detail="intra_source_version_conflict", raw_keys=(qkey,),
                )
            elif (
                specific_arch_probe
                and cov is not None
                and (cov.s_failed or cov.s_truncated)
                and arch in req_concrete
            ):
                reasons.append("probe_specific_status_failed_or_truncated:%s" % qkey)
                instances[("confirmed_concrete", arch)] = PackageEvidence(
                    base=base, arch=arch, arch_state="confirmed_concrete",
                    version="", install_status="conflict", source="exact",
                    completeness="target_only", confidence="none",
                    detail="requested_arch_status_failed_or_truncated", raw_keys=(qkey,),
                )
            elif bv is not None and ev is not None:
                if bv != ev:
                    reasons.append("version_conflict:%s:bulk=%s:exact=%s" % (qkey, bv, ev))
                    instances[("confirmed_concrete", arch)] = PackageEvidence(
                        base=base, arch=arch, arch_state="confirmed_concrete",
                        version="", install_status="conflict", source="merged",
                        completeness=comp, confidence="none",
                        detail="same_key_version_conflict", raw_keys=(qkey,),
                    )
                else:
                    instances[("confirmed_concrete", arch)] = PackageEvidence(
                        base=base, arch=arch, arch_state="confirmed_concrete",
                        version=ev, install_status="installed_ok", source="merged",
                        completeness=comp, confidence="high", raw_keys=(qkey,),
                    )
            elif ev is not None:
                instances[("confirmed_concrete", arch)] = PackageEvidence(
                    base=base, arch=arch, arch_state="confirmed_concrete",
                    version=ev, install_status="installed_ok", source="exact",
                    completeness="complete" if is_enum else "target_only",
                    confidence="high", raw_keys=(qkey,),
                )
            elif bv is None:
                if (specific_arch_probe or full_base_probe) and arch in req_concrete:
                    reasons.append("probe_requested_arch_unconfirmed:%s" % qkey)
                    instances[("confirmed_concrete", arch)] = PackageEvidence(
                        base=base, arch=arch, arch_state="confirmed_concrete",
                        version="", install_status="conflict", source="exact",
                        completeness="target_only", confidence="none",
                        detail="requested_arch_unconfirmed_in_probe", raw_keys=(qkey,),
                    )
            else:
                if is_enum:
                    group_conflict = True
                    reasons.append("enum_drift_extra_bulk_arch:%s" % qkey)
                    instances[("confirmed_concrete", arch)] = PackageEvidence(
                        base=base, arch=arch, arch_state="confirmed_concrete",
                        version="", install_status="conflict", source="bulk",
                        completeness=comp, confidence="none",
                        detail="bulk_arch_absent_in_exact_enum", raw_keys=(qkey,),
                    )
                elif (
                    full_base_probe
                    or unknown_scope_probe
                    or (specific_arch_probe and arch in req_concrete)
                ):
                    if full_base_probe and cov is not None and cov.w_complete_enum:
                        detail = "bulk_arch_absent_in_probe"
                        reason_tag = "probe_coverage_absent_bulk_arch:%s" % qkey
                    elif full_base_probe:
                        detail = "bulk_arch_unconfirmed_in_probe"
                        reason_tag = "probe_coverage_unconfirmed_bulk_arch:%s" % qkey
                    elif unknown_scope_probe:
                        detail = "bulk_arch_unconfirmed_unknown_probe_scope"
                        reason_tag = "probe_coverage_unknown_scope:%s" % qkey
                    else:
                        detail = "bulk_arch_unconfirmed_in_specific_probe"
                        reason_tag = "probe_coverage_unconfirmed_specific_arch:%s" % qkey
                    reasons.append(reason_tag)
                    if b.exact_all is not None:
                        group_conflict = True
                        reasons.append("contradictory_all_and_concrete:%s" % base)
                    instances[("confirmed_concrete", arch)] = PackageEvidence(
                        base=base, arch=arch, arch_state="confirmed_concrete",
                        version="", install_status="conflict", source="bulk",
                        completeness=comp, confidence="none",
                        detail=detail, raw_keys=(qkey,),
                    )
                else:
                    instances[("confirmed_concrete", arch)] = PackageEvidence(
                        base=base, arch=arch, arch_state="confirmed_concrete",
                        version=bv or "", install_status="unconfirmed", source="bulk",
                        completeness=comp,
                        confidence="medium" if packages_complete else "low",
                        raw_keys=(qkey,),
                    )

        # 2. Merge Architecture: all by exact (confirmed_all, "all") identity.
        all_key = "%s:all" % base
        req_all = ("all" in req_arches)
        if b.rej_all:
            instances[("confirmed_all", "all")] = PackageEvidence(
                base=base, arch="all", arch_state="confirmed_all",
                version="", install_status="rejected", source="exact",
                completeness="target_only", confidence="none",
                detail="exact_rejected", raw_keys=(all_key,),
            )
        elif b.bulk_all_conflict or b.exact_all_conflict:
            reasons.append("intra_source_version_conflict:%s" % all_key)
            instances[("confirmed_all", "all")] = PackageEvidence(
                base=base, arch="all", arch_state="confirmed_all",
                version="", install_status="conflict",
                source="exact" if b.exact_all_conflict else "bulk",
                completeness=comp, confidence="none",
                detail="intra_source_version_conflict", raw_keys=(all_key,),
            )
        elif (
            specific_arch_probe
            and cov is not None
            and (cov.s_failed or cov.s_truncated)
            and req_all
        ):
            reasons.append("probe_specific_status_failed_or_truncated:%s" % all_key)
            instances[("confirmed_all", "all")] = PackageEvidence(
                base=base, arch="all", arch_state="confirmed_all",
                version="", install_status="conflict", source="exact",
                completeness="target_only", confidence="none",
                detail="requested_arch_status_failed_or_truncated", raw_keys=(all_key,),
            )
        elif b.bulk_all is not None and b.exact_all is not None:
            if b.bulk_all != b.exact_all:
                reasons.append(
                    "version_conflict:%s:bulk=%s:exact=%s"
                    % (all_key, b.bulk_all, b.exact_all)
                )
                instances[("confirmed_all", "all")] = PackageEvidence(
                    base=base, arch="all", arch_state="confirmed_all",
                    version="", install_status="conflict", source="merged",
                    completeness=comp, confidence="none",
                    detail="same_key_version_conflict", raw_keys=(all_key,),
                )
            else:
                instances[("confirmed_all", "all")] = PackageEvidence(
                    base=base, arch="all", arch_state="confirmed_all",
                    version=b.exact_all, install_status="installed_ok", source="merged",
                    completeness=comp, confidence="high", raw_keys=(all_key,),
                )
        elif b.exact_all is not None:
            instances[("confirmed_all", "all")] = PackageEvidence(
                base=base, arch="all", arch_state="confirmed_all",
                version=b.exact_all, install_status="installed_ok", source="exact",
                completeness="complete" if is_enum else "target_only",
                confidence="high", raw_keys=(all_key,),
            )
        elif b.bulk_all is not None:
            if is_enum:
                group_conflict = True
                reasons.append("enum_drift_extra_bulk_all:%s" % base)
                instances[("confirmed_all", "all")] = PackageEvidence(
                    base=base, arch="all", arch_state="confirmed_all",
                    version="", install_status="conflict", source="bulk",
                    completeness=comp, confidence="none",
                    detail="bulk_all_absent_in_exact_enum", raw_keys=(all_key,),
                )
            elif (
                full_base_probe
                or unknown_scope_probe
                or (specific_arch_probe and req_all)
            ):
                if full_base_probe and cov is not None and cov.w_complete_enum:
                    detail = "bulk_all_absent_in_probe"
                    reason_tag = "probe_coverage_absent_bulk_all:%s" % base
                elif full_base_probe:
                    detail = "bulk_all_unconfirmed_in_probe"
                    reason_tag = "probe_coverage_unconfirmed_bulk_all:%s" % base
                elif unknown_scope_probe:
                    detail = "bulk_all_unconfirmed_unknown_probe_scope"
                    reason_tag = "probe_coverage_unknown_scope:%s" % all_key
                else:
                    detail = "bulk_all_unconfirmed_in_specific_probe"
                    reason_tag = "probe_coverage_unconfirmed_specific_all:%s" % base
                reasons.append(reason_tag)
                if b.exact_concrete or b.bulk_concrete:
                    group_conflict = True
                    reasons.append("contradictory_all_and_concrete:%s" % base)
                instances[("confirmed_all", "all")] = PackageEvidence(
                    base=base, arch="all", arch_state="confirmed_all",
                    version="", install_status="conflict", source="bulk",
                    completeness=comp, confidence="none",
                    detail=detail, raw_keys=(all_key,),
                )
            else:
                instances[("confirmed_all", "all")] = PackageEvidence(
                    base=base, arch="all", arch_state="confirmed_all",
                    version=b.bulk_all, install_status="unconfirmed", source="bulk",
                    completeness=comp,
                    confidence="medium" if packages_complete else "low",
                    raw_keys=(all_key,),
                )
        elif cov is not None and req_all:
            reasons.append("probe_requested_arch_unconfirmed:%s" % all_key)
            instances[("confirmed_all", "all")] = PackageEvidence(
                base=base, arch="all", arch_state="confirmed_all",
                version="", install_status="conflict", source="exact",
                completeness="target_only", confidence="none",
                detail="requested_arch_unconfirmed_in_probe", raw_keys=(all_key,),
            )

        # 3. Reconcile bare keys (bulk_bare / exact_bare) with confirmed exact identities.
        if (
            b.bulk_bare is not None
            or b.exact_bare is not None
            or b.bulk_bare_conflict
            or b.exact_bare_conflict
        ):
            if b.rej_bare:
                pass  # Group-level bare_rejected blocks all findings in P1.
            elif b.bulk_bare_conflict or b.exact_bare_conflict:
                group_conflict = True
                reasons.append("intra_source_bare_conflict:%s" % base)
                instances[("unknown", "")] = PackageEvidence(
                    base=base, arch="", arch_state="unknown",
                    version="", install_status="conflict",
                    source="exact" if b.exact_bare_conflict else "bulk",
                    completeness=comp, confidence="none",
                    detail="intra_source_bare_conflict", raw_keys=(base,),
                )
            elif b.exact_bare is not None:
                unpaired_bulk_vers = [
                    bv for arch, bv in sorted(b.bulk_concrete.items())
                    if arch not in b.exact_concrete and arch not in b.rej_concrete
                ]
                if b.bulk_all is not None and b.exact_all is None and not b.rej_all:
                    unpaired_bulk_vers.append(b.bulk_all)
                if b.bulk_bare is not None and b.bulk_bare != b.exact_bare:
                    group_conflict = True
                    reasons.append(
                        "bare_version_conflict:%s:bulk=%s:exact=%s"
                        % (base, b.bulk_bare, b.exact_bare)
                    )
                    instances[("unknown", "")] = PackageEvidence(
                        base=base, arch="", arch_state="unknown",
                        version="", install_status="conflict", source="merged",
                        completeness=comp, confidence="none",
                        detail="bare_version_conflict", raw_keys=(base,),
                    )
                elif any(bv != b.exact_bare for bv in unpaired_bulk_vers):
                    group_conflict = True
                    reasons.append("aliased_exact_bare_version_conflict:%s" % base)
                    instances[("unknown", "")] = PackageEvidence(
                        base=base, arch="", arch_state="unknown",
                        version="", install_status="conflict", source="merged",
                        completeness=comp, confidence="none",
                        detail="aliased_exact_bare_version_conflict", raw_keys=(base,),
                    )
                else:
                    instances[("unknown", "")] = PackageEvidence(
                        base=base, arch="", arch_state="unknown",
                        version=b.exact_bare, install_status="installed_ok",
                        source="merged" if b.bulk_bare is not None else "exact",
                        completeness=comp, confidence="medium", raw_keys=(base,),
                    )
            else:
                # Only bulk carries a bare key; identify exact identities not yet
                # paired with a qualified bulk key.
                unpaired_exact: list[tuple[ArchState, str, str]] = []
                if (
                    b.exact_all is not None
                    and b.bulk_all is None
                    and not b.rej_all
                    and not b.exact_all_conflict
                ):
                    unpaired_exact.append(("confirmed_all", "all", b.exact_all))
                for arch in sorted(b.exact_concrete):
                    if (
                        arch not in b.bulk_concrete
                        and arch not in b.rej_concrete
                        and arch not in b.exact_concrete_conflicts
                    ):
                        unpaired_exact.append(
                            ("confirmed_concrete", arch, b.exact_concrete[arch])
                        )

                unpaired_rej: list[tuple[ArchState, str]] = []
                if (b.rej_all or b.exact_all_conflict) and b.bulk_all is None:
                    unpaired_rej.append(("confirmed_all", "all"))
                for arch in sorted(b.rej_concrete | b.exact_concrete_conflicts):
                    if arch not in b.bulk_concrete:
                        unpaired_rej.append(("confirmed_concrete", arch))

                if len(unpaired_exact) == 1 and not unpaired_rej:
                    st, arch, ev = unpaired_exact[0]
                    qkey = "%s:%s" % (base, arch)
                    if b.bulk_bare != ev:
                        group_conflict = True
                        reasons.append(
                            "aliased_version_conflict:%s:bulk=%s:exact=%s"
                            % (qkey, b.bulk_bare, ev)
                        )
                        instances[(st, arch)] = PackageEvidence(
                            base=base, arch=arch, arch_state=st,
                            version="", install_status="conflict", source="merged",
                            completeness=comp, confidence="none",
                            detail="aliased_bare_bulk_version_conflict",
                            raw_keys=(base, qkey),
                        )
                    elif packages_complete or is_enum:
                        # Complete bulk table or full bare-name enumeration links
                        # the sole bare bulk entry to the sole unpaired exact identity.
                        instances[(st, arch)] = PackageEvidence(
                            base=base, arch=arch, arch_state=st,
                            version=ev, install_status="installed_ok", source="merged",
                            completeness=comp, confidence="high",
                            raw_keys=(base, qkey),
                        )
                    else:
                        # Without complete bulk or bare-name enumeration, a single
                        # exact concrete/all row cannot prove bare bulk belongs to it.
                        instances[("unknown", "")] = PackageEvidence(
                            base=base, arch="", arch_state="unknown",
                            version=b.bulk_bare or "", install_status="unconfirmed",
                            source="bulk", completeness="partial", confidence="low",
                            detail="unlinked_bare_bulk_incomplete_enum",
                            raw_keys=(base,),
                        )
                elif len(unpaired_exact) > 1 and not unpaired_rej:
                    if is_enum:
                        if any(ev == b.bulk_bare for _st, _arch, ev in unpaired_exact):
                            # Complete bare-name enumeration already confirmed all
                            # installed instances via -W + -s; a matching bare bulk
                            # row is redundant evidence, not identity ambiguity.
                            pass
                        else:
                            group_conflict = True
                            reasons.append(
                                "enum_drift_bare_bulk_version:%s:bulk=%s"
                                % (base, b.bulk_bare)
                            )
                            instances[("unknown", "")] = PackageEvidence(
                                base=base, arch="", arch_state="unknown",
                                version="", install_status="conflict", source="merged",
                                completeness=comp, confidence="none",
                                detail="enum_drift_bare_bulk_version",
                                raw_keys=(base,),
                            )
                    else:
                        group_conflict = True
                        reasons.append("ambiguous_bare_bulk_alias:%s" % base)
                        instances[("unknown", "")] = PackageEvidence(
                            base=base, arch="", arch_state="unknown",
                            version="", install_status="conflict", source="bulk",
                            completeness=comp, confidence="none",
                            detail="ambiguous_bare_bulk_alias", raw_keys=(base,),
                        )
                elif unpaired_exact and unpaired_rej:
                    group_conflict = True
                    reasons.append("ambiguous_bare_bulk_alias:%s" % base)
                    instances[("unknown", "")] = PackageEvidence(
                        base=base, arch="", arch_state="unknown",
                        version="", install_status="conflict", source="bulk",
                        completeness=comp, confidence="none",
                        detail="ambiguous_bare_bulk_alias", raw_keys=(base,),
                    )
                elif len(unpaired_rej) == 1:
                    # Sole unpaired exact identity was rejected: bare bulk must
                    # not survive as an independent unknown proof.
                    pass
                elif len(unpaired_rej) > 1:
                    group_conflict = True
                    reasons.append("ambiguous_bare_bulk_rejected:%s" % base)
                    instances[("unknown", "")] = PackageEvidence(
                        base=base, arch="", arch_state="unknown",
                        version="", install_status="conflict", source="bulk",
                        completeness=comp, confidence="none",
                        detail="ambiguous_bare_bulk_rejected", raw_keys=(base,),
                    )
                elif b.exact_concrete or b.exact_all is not None or b.rej_concrete or b.rej_all:
                    if is_enum:
                        group_conflict = True
                        reasons.append("enum_drift_extra_bare_bulk:%s" % base)
                        instances[("unknown", "")] = PackageEvidence(
                            base=base, arch="", arch_state="unknown",
                            version="", install_status="conflict", source="bulk",
                            completeness=comp, confidence="none",
                            detail="enum_drift_extra_bare_bulk", raw_keys=(base,),
                        )
                    elif full_base_probe or unknown_scope_probe:
                        reasons.append("probe_coverage_stale_bulk_bare:%s" % base)
                        instances[("unknown", "")] = PackageEvidence(
                            base=base, arch="", arch_state="unknown",
                            version="", install_status="conflict", source="bulk",
                            completeness=comp, confidence="none",
                            detail=(
                                "bulk_bare_absent_in_probe"
                                if (full_base_probe and cov is not None and cov.w_complete_enum)
                                else "bulk_bare_unconfirmed_in_probe"
                            ),
                            raw_keys=(base,),
                        )
                    else:
                        instances[("unknown", "")] = PackageEvidence(
                            base=base, arch="", arch_state="unknown",
                            version=b.bulk_bare or "", install_status="unconfirmed",
                            source="bulk", completeness=comp, confidence="low",
                            raw_keys=(base,),
                        )
                else:
                    if full_base_probe or unknown_scope_probe:
                        group_conflict = True
                        reasons.append("probe_coverage_stale_bulk_bare:%s" % base)
                        instances[("unknown", "")] = PackageEvidence(
                            base=base, arch="", arch_state="unknown",
                            version="", install_status="conflict", source="bulk",
                            completeness=comp, confidence="none",
                            detail="bulk_bare_unconfirmed_in_probe", raw_keys=(base,),
                        )
                    else:
                        instances[("unknown", "")] = PackageEvidence(
                            base=base, arch="", arch_state="unknown",
                            version=b.bulk_bare or "", install_status="unconfirmed",
                            source="bulk", completeness=comp,
                            confidence="medium" if packages_complete else "low",
                            raw_keys=(base,),
                        )

        # A binary package cannot be both ``Architecture: all`` and a concrete
        # architecture at once. If the two identities ever coexist as live
        # evidence, the identity is contradictory: fail closed here instead of
        # trusting the producer to have rejected the stanza already.
        live_states = {
            r.arch_state for r in instances.values()
            if r.install_status in ("installed_ok", "unconfirmed")
        }
        if {"confirmed_all", "confirmed_concrete"} <= live_states:
            group_conflict = True
            reasons.append("contradictory_all_and_concrete:%s" % base)

        # A target (bare base or base:arch) that was eligible for a targeted
        # probe but never executed because the rescan query budget ran out has
        # no exact evidence for that target. Unless a FULL_BASE probe already
        # covered the entire base, demote matching bulk-only (unconfirmed)
        # instances — and materialize missing arch-qualified unprobed instances —
        # so they fail closed in P7 without clobbering exact/rejected siblings.
        unp_bare = base in unprobed_bare
        unp_concretes = unprobed_concrete.get(base, set())
        unp_all = base in unprobed_all
        if (unp_bare or unp_concretes or unp_all) and not (is_enum or full_base_probe):
            demoted_any = False
            for key, ev in list(instances.items()):
                st, arch = key
                if ev.install_status != "unconfirmed":
                    continue
                if (
                    unp_bare
                    or (st == "confirmed_concrete" and arch in unp_concretes)
                    or (st == "confirmed_all" and unp_all)
                ):
                    instances[key] = PackageEvidence(
                        base=ev.base, arch=ev.arch, arch_state=ev.arch_state,
                        version=ev.version, install_status="unprobed",
                        source=ev.source, completeness=ev.completeness,
                        confidence="none", detail="probe_budget_excluded",
                        raw_keys=ev.raw_keys,
                    )
                    demoted_any = True
            for uarch in sorted(unp_concretes):
                if ("confirmed_concrete", uarch) not in instances:
                    instances[("confirmed_concrete", uarch)] = PackageEvidence(
                        base=base, arch=uarch, arch_state="confirmed_concrete",
                        version="", install_status="unprobed",
                        source="bulk", completeness=comp, confidence="none",
                        detail="probe_budget_excluded",
                        raw_keys=("%s:%s" % (base, uarch),),
                    )
                    demoted_any = True
            if unp_all and ("confirmed_all", "all") not in instances:
                instances[("confirmed_all", "all")] = PackageEvidence(
                    base=base, arch="all", arch_state="confirmed_all",
                    version="", install_status="unprobed",
                    source="bulk", completeness=comp, confidence="none",
                    detail="probe_budget_excluded",
                    raw_keys=("%s:all" % base,),
                )
                demoted_any = True
            has_exact_evidence = (
                cov is not None
                or is_enum
                or bool(b.exact_concrete)
                or b.exact_all is not None
                or b.exact_bare is not None
                or bool(b.rej_concrete)
                or b.rej_all
                or b.rej_bare
            )
            if unp_bare and not instances and not has_exact_evidence:
                instances[("unknown", "")] = PackageEvidence(
                    base=base, arch="", arch_state="unknown",
                    version=b.bulk_bare or "", install_status="unprobed",
                    source="bulk", completeness=comp, confidence="none",
                    detail="probe_budget_excluded", raw_keys=(base,),
                )
                demoted_any = True
            if demoted_any:
                reasons.append("probe_budget_excluded:%s" % base)

        ordered_instances = tuple(
            instances[k] for k in sorted(instances.keys())
        )
        groups[base] = PackageEvidenceGroup(
            base=base,
            instances=ordered_instances,
            bulk_complete=bool(packages_complete),
            exact_enumerated=is_enum,
            bare_rejected=b.rej_bare,
            group_conflict=group_conflict,
            conflict_reasons=tuple(sorted(reasons)),
            probe_scope=probe_scope,
            probe_coverage=cov,
            bare_probe_budget_excluded=unp_bare and specific_arch_probe,
        )
    return groups


def evaluate_package_proof(
    group: PackageEvidenceGroup | None,
    *,
    base: str,
    want_arch: str = "",
    fixed_version: str,
    compare_versions: Any,
) -> ProofDecision:
    """Evaluate fail-closed proof rules P1-P8 on a normalized evidence group."""
    want = str(want_arch or "").strip()
    if want and not _VALID_ARCH_RE.fullmatch(want):
        return ProofDecision(proved=False, reason="invalid_target_arch")
    if ":" in str(base or ""):
        return ProofDecision(proved=False, reason="invalid_target_arch")
    if group is None:
        return ProofDecision(proved=False, reason="no_evidence")

    # P1 (R5 + R6): explicit rejection outranks all version-only evidence.
    if group.bare_rejected:
        return ProofDecision(proved=False, reason="exact_rejected")
    if not want:
        if any(r.install_status == "rejected" for r in group.instances):
            return ProofDecision(proved=False, reason="exact_rejected")
    elif want == "all":
        if any(
            r.arch_state == "confirmed_all" and r.install_status == "rejected"
            for r in group.instances
        ):
            return ProofDecision(proved=False, reason="exact_rejected")
    else:
        if any(
            r.arch_state == "confirmed_concrete"
            and r.arch == want
            and r.install_status == "rejected"
            for r in group.instances
        ):
            return ProofDecision(proved=False, reason="exact_rejected")

    # P2 (R1): version/status/alias conflict always fails closed.
    if group.group_conflict:
        return ProofDecision(proved=False, reason="evidence_conflict")
    if not want:
        if any(r.install_status == "conflict" for r in group.instances):
            return ProofDecision(proved=False, reason="evidence_conflict")
    elif want == "all":
        if any(
            r.arch_state == "confirmed_all" and r.install_status == "conflict"
            for r in group.instances
        ):
            return ProofDecision(proved=False, reason="evidence_conflict")
    else:
        if any(
            r.arch_state == "confirmed_concrete"
            and r.arch == want
            and r.install_status == "conflict"
            for r in group.instances
        ):
            return ProofDecision(proved=False, reason="evidence_conflict")

    # P4 (R8): absence of any instance evidence defaults to unverified.
    if not group.instances:
        return ProofDecision(proved=False, reason="no_evidence")

    # P5 (R2 + R3): strict architecture identity matching.
    if not want:
        matched = group.instances
    elif want == "all":
        matched = tuple(r for r in group.instances if r.arch_state == "confirmed_all")
    else:
        matched = tuple(
            r for r in group.instances
            if r.arch_state == "confirmed_concrete" and r.arch == want
        )
    if not matched:
        return ProofDecision(proved=False, reason="arch_not_confirmed")

    # P6 (R7): incomplete bulk requires full bare-name enumeration for unqualified targets.
    if not want and group.bare_probe_budget_excluded:
        return ProofDecision(proved=False, reason="bare_probe_budget_excluded", matched=matched)
    if not want and not group.bulk_complete and not group.exact_enumerated:
        return ProofDecision(
            proved=False, reason="incomplete_enumeration", matched=matched,
        )

    # P7: every matched instance must carry a usable non-empty version and status.
    if not all(
        r.install_status in ("installed_ok", "unconfirmed") and bool(r.version)
        for r in matched
    ):
        return ProofDecision(
            proved=False, reason="status_not_confirmed", matched=matched,
        )

    # P8: Debian dpkg version comparison (epoch/tilde/backport aware).
    if compare_versions is None:
        return ProofDecision(
            proved=False, reason="version_comparator_unavailable", matched=matched,
        )
    if not all(compare_versions(r.version, fixed_version) >= 0 for r in matched):
        return ProofDecision(
            proved=False, reason="version_below_fixed", matched=matched,
        )
    return ProofDecision(proved=True, reason="proved", matched=matched)


def _matching_package_versions(pkg: str, after_packages: Mapping[str, str], *,
                               arch: str = "") -> dict[str, str]:
    """Installed version(s) of ``pkg`` under strict multi-arch rules.

    Exact keys only: ``zlib1g`` may match ``zlib1g`` or ``zlib1g:<valid_arch>``,
    never ``zlib1g-dev``. A finding that names one architecture (``zlib1g:i386``
    or ``extra["arch"] == "i386"``) only ever resolves that architecture, so an
    ``amd64`` upgrade can never be reported as fixing an ``i386`` finding.
    ``arch="all"`` only matches explicit ``pkg:all`` (``confirmed_all``) and
    never consumes an unknown bare key; an invalid non-empty ``arch`` returns
    empty.
    """
    base, explicit_arch = _split_pkg_key(pkg)
    if ":" in base:
        return {}
    raw_arch = str(arch or "").strip()
    if raw_arch and not _VALID_ARCH_RE.fullmatch(raw_arch):
        return {}
    if explicit_arch and raw_arch and explicit_arch != raw_arch:
        return {}
    want_arch = explicit_arch or raw_arch

    if want_arch == "all":
        all_key = "%s:all" % base
        version = after_packages.get(all_key)
        return {all_key: version} if version else {}
    if want_arch:
        qualified = "%s:%s" % (base, want_arch)
        version = after_packages.get(qualified)
        return {qualified: version} if version else {}

    out: dict[str, str] = {}
    for key, value in after_packages.items():
        if not value:
            continue
        kbase, _karch, _kstate = _parse_key_identity(str(key))
        if kbase == base:
            out[str(key)] = value
    return out


def rescan_delta(baseline: Sequence[Finding], current: Sequence[Finding], *,
                 verified_sources: set[str] | None = None,
                 after_packages: Mapping[str, str] | None = None,
                 packages_complete: bool = True,
                 exact_packages: Mapping[str, str] | None = None,
                 exact_rejected: Sequence[str] | None = None,
                 exact_enumerated: Sequence[str] | None = None,
                 exact_probe_coverage: Mapping[str, ProbeCoverage] | None = None,
                 exact_unprobed: Sequence[str] | None = None) -> dict[str, Any]:
    """Compare by finding id and require current coverage to verify disappearance.

    ``verified_sources`` is the set of ``Finding.source`` strings whose engine ran
    (and was not truncated) in the *current* scan. A baseline finding whose source
    is absent because its engine did not run is reported as ``unverified``, never
    as ``fixed``: "not looked at" is not "gone".

    ``after_packages`` maps component -> installed version from the *current*
    scan. A package finding whose apt candidate disappears is only ``fixed`` when
    the installed version is actually >= the baseline ``fixed_version``; otherwise
    it is ``unverified``. This closes the case where a security-pocket candidate
    vanishes because the source changed but the vulnerable version is still
    installed.

    ``exact_packages``, ``exact_rejected``, ``exact_enumerated``,
    ``exact_probe_coverage``, ``exact_unprobed``, and ``after_packages`` are
    normalized once via :func:`normalize_package_evidence` into typed per-base
    evidence groups before proving individual findings, so cross-source alias
    conflicts, ``Architecture: all`` vs unknown-bare-key mismatches, explicit
    status rejections, and budget-excluded (unprobed) targets all fail closed
    consistently.
    """
    before = {f.finding_id: f for f in baseline}
    after = {f.finding_id: f for f in current}
    missing = [before[i] for i in sorted(before.keys() - after.keys())]

    def _verified(source: str) -> bool:
        if verified_sources is None:
            return True
        for pattern in verified_sources:
            if pattern.endswith("*") and source.startswith(pattern[:-1]):
                return True
            if source == pattern:
                return True
        return False

    has_pkg_missing = any(f.category == "package" and f.fixed_version for f in missing)
    evidence_by_base: dict[str, PackageEvidenceGroup] = (
        normalize_package_evidence(
            after_packages=after_packages,
            packages_complete=packages_complete,
            exact_packages=exact_packages,
            exact_rejected=exact_rejected,
            exact_enumerated=exact_enumerated,
            exact_probe_coverage=exact_probe_coverage,
            exact_unprobed=exact_unprobed,
        )
        if has_pkg_missing
        else {}
    )
    try:
        from vedax_ops_tracker import compare_versions as _compare_versions
    except ImportError:
        _compare_versions = None

    def _version_proves(f: Finding) -> bool:
        if f.category != "package" or not f.fixed_version:
            return True
        apt_source = str(f.source or "").startswith("apt list --upgradable")
        if (
            after_packages is None
            and exact_packages is None
            and exact_rejected is None
            and exact_enumerated is None
            and exact_probe_coverage is None
            and exact_unprobed is None
        ):
            # Old snapshots carry no package map. Never let an apt candidate
            # disappearance alone prove a fix; other engines keep their source
            # verification for compatibility.
            return not apt_source
        if _compare_versions is None:
            return False

        finding_arch = str((f.extra or {}).get("arch") or "").strip()

        def _prove_one(pkg_name: str, *, pkg_arch: str = "") -> ProofDecision:
            base, explicit_arch = _split_pkg_key(pkg_name)
            if ":" in base:
                return ProofDecision(proved=False, reason="invalid_target_arch")
            raw_pkg_arch = str(pkg_arch or "").strip()
            if raw_pkg_arch and not _VALID_ARCH_RE.fullmatch(raw_pkg_arch):
                return ProofDecision(proved=False, reason="invalid_target_arch")
            if explicit_arch and raw_pkg_arch and explicit_arch != raw_pkg_arch:
                return ProofDecision(proved=False, reason="conflicting_target_arch")
            want_arch = explicit_arch or raw_pkg_arch
            return evaluate_package_proof(
                evidence_by_base.get(base),
                base=base,
                want_arch=want_arch,
                fixed_version=f.fixed_version,
                compare_versions=_compare_versions,
            )

        # debsecan keys on the *source* package; extra["packages"] lists every
        # affected binary. When that list exists, prove all of them — never let
        # a same-named binary (source == one binary) short-circuit the rest.
        binaries = [str(p) for p in ((f.extra or {}).get("packages") or []) if p]
        if binaries and not apt_source:
            return all(_prove_one(bin_pkg).proved for bin_pkg in binaries)
        return _prove_one(f.component, pkg_arch=finding_arch).proved

    fixed: list[Finding] = []
    unverified: list[Finding] = []
    for f in missing:
        if _verified(f.source) and _version_proves(f):
            fixed.append(f)
        else:
            unverified.append(f)
    new = [after[i] for i in after.keys() - before.keys()]
    remaining = [after[i] for i in before.keys() & after.keys()]
    counts = {"fixed": len(fixed), "new": len(new), "remaining": len(remaining)}
    if unverified:
        counts["unverified"] = len(unverified)
    return {
        "fixed": [f.as_dict() for f in fixed],
        "new": [f.as_dict() for f in new],
        "remaining": [f.as_dict() for f in remaining],
        "unverified": [f.as_dict() for f in unverified],
        "counts": counts,
        "verdict": ("FIXED" if not remaining and not new and not unverified and fixed
                    else "PARTIAL" if fixed or unverified
                    else "NO_CHANGE"),
    }


def mark_verified(findings: Sequence[Finding], fixed_ids: Iterable[str]) -> list[Finding]:
    """Set ``verify_state`` on findings a rescan proved gone."""
    ids = set(fixed_ids)
    out: list[Finding] = []
    for f in findings:
        if f.finding_id in ids:
            # Deep-copy ``extra``: the verified clone is a different object and
            # mutating it (adding verification evidence) must not touch the
            # baseline finding it came from.
            clone = Finding(**copy.deepcopy(f.__dict__))
            clone.status = FIXED
            clone.verify_state = "VERIFIED_FIXED"
            out.append(clone)
        else:
            out.append(f)
    return out
