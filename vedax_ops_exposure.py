"""Classify supplied, offline listener records. No collection or scans."""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

EXPECTED = "EXPECTED_EXPOSURE"
MISCONFIGURED = "MISCONFIGURED_EXPOSURE"
UNNECESSARY = "UNNECESSARY_EXPOSURE"
UNVERIFIED = "UNVERIFIED_EXPOSURE"

#: process -> (state, ports it is expected to serve, reason)
BUSINESS: dict[str, tuple[str, frozenset[int], str]] = {
    "nginx": (EXPECTED, frozenset({80, 443}), "HTTP and TLS"),
    "sshd": (EXPECTED, frozenset({22}), "remote administration"),
    "python3": (UNVERIFIED, frozenset(), "attributed to python3 but the service is unknown"),
    "python": (UNVERIFIED, frozenset(), "attributed to python but the service is unknown"),
    "docker-proxy": (UNVERIFIED, frozenset(), "container port mapping"),
}

#: loopback-only services that must never be public
LOOPBACK_ONLY = frozenset({5432, 6379, 3306, 27017, 9200, 11211})

_SS_RE = re.compile(
    r"^(?P<proto>tcp|udp)\s+\S+\s+\S+\s+(?P<addr>\S+):(?P<port>\d+|\*)\s+\S+\s+users:\(\("
    r'"(?P<proc>[^"]+)",pid=(?P<pid>\d+)')
_SS_NOPROC_RE = re.compile(
    r"^(?P<proto>tcp|udp)\s+\S+\s+\S+\s+(?P<addr>\S+):(?P<port>\d+|\*)\s+\S+\s*$")


def _is_loopback(addr: str) -> bool:
    value = (addr or "").strip().strip("[]")
    return value in ("127.0.0.1", "::1", "localhost") or value.startswith("127.")


def parse_ss(text: str) -> list[dict[str, Any]]:
    """Parse ``ss -ltnp`` / ``ss -lunp`` into attributed listener rows.

    Token-based on purpose: the columns are fixed (State, Recv-Q, Send-Q, Local,
    Peer, users) but ``ss`` may or may not prefix the protocol, so a single
    regex kept missing the common ``LISTEN ...`` form.
    """
    rows: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        proto = "tcp"
        if parts[0] in ("tcp", "udp"):
            proto = parts[0]
            parts = parts[1:]
        if not parts or parts[0] not in ("LISTEN", "UNCONN"):
            continue
        if len(parts) < 4:
            continue
        local = parts[3]
        addr, _, port_text = local.rpartition(":")
        if not addr:
            addr, port_text = local, ""
        try:
            port = int(port_text)
        except ValueError:
            port = 0
        users = " ".join(parts[5:]) if len(parts) > 5 else ""
        match = re.search(r'users:\(\("([^"]+)",pid=(\d+)', users)
        rows.append({
            "proto": proto,
            "addr": addr.strip("[]"),
            "port": port,
            "process": match.group(1) if match else "",
            "pid": int(match.group(2)) if match else 0,
        })
    return rows


def _parse_firewall(text: str) -> dict[str, Any]:
    """Extract the input policy and accepted tcp/udp ports from ``nft list ruleset``."""
    info: dict[str, Any] = {"policy": "", "allowed": set(), "ok": False}
    if not text:
        return info
    if "policy drop" in text:
        info["policy"] = "drop"
    elif "policy accept" in text:
        info["policy"] = "accept"
    for match in re.finditer(r"(?:tcp|udp)\s+dport\s+(?:\{([^}]*)\}|(\d+))[^;\n]*accept", text):
        chunk = match.group(1) or match.group(2) or ""
        for token in re.split(r"[,\s]+", chunk):
            if token.isdigit():
                info["allowed"].add(int(token))
    info["ok"] = bool(info["policy"])
    return info


_DOCKER_PUBLISH_RE = re.compile(r"(?:(?P<host>[^\s,]+?):)?(?P<port>\d+)->")


def _docker_ports(text: str) -> set[int]:
    """Ports published by containers (``docker ps --format '{{.Ports}}'``).

    The bind address matters: ``127.0.0.1:6379->6379/tcp`` is a loopback-only
    publish and must not make port 6379 look like an expected public service.
    """
    ports: set[int] = set()
    for match in _DOCKER_PUBLISH_RE.finditer(text or ""):
        host = (match.group("host") or "").strip().strip("[]")
        if host.startswith("127.") or host in ("::1", "localhost"):
            continue
        ports.add(int(match.group("port")))
    return ports


def classify_listener(row: Mapping[str, Any], *, firewall: Mapping[str, Any] | None = None,
                      docker_ports: Iterable[int] = ()) -> tuple[str, str]:
    """(state, reason) for one attributed listener."""
    addr = str(row.get("addr") or "")
    port = int(row.get("port") or 0)
    process = str(row.get("process") or "")
    if _is_loopback(addr):
        return EXPECTED, "loopback only; not reachable from the network"
    # A database/cache port is a misconfiguration regardless of *how* it became
    # public: a container publish does not make exposing 6379 acceptable.
    if port in LOOPBACK_ONLY:
        return MISCONFIGURED, "database/cache port %d must not be exposed" % port
    if port in set(docker_ports):
        return EXPECTED, "published by a container that is part of the service"

    fw = firewall or {}
    reachable = True
    if fw.get("ok") and fw.get("policy") == "drop":
        reachable = port in (fw.get("allowed") or set())

    entry = BUSINESS.get(process)
    if entry:
        state, ports, reason = entry
        if state != EXPECTED:
            # Known-but-unattributed (python3, docker-proxy): keep the honest
            # UNVERIFIED verdict even when the firewall happens to block it.
            return state, reason
        if ports and port not in ports:
            return MISCONFIGURED, ("%s is not expected on %d (expected %s)"
                                   % (process, port, sorted(ports)))
        if not reachable:
            return EXPECTED, "%s; blocked by the host firewall" % reason
        return EXPECTED, reason
    if not reachable:
        return UNNECESSARY, "no known business role and blocked by the host firewall"
    return UNVERIFIED, "process %s on %d has no recorded business role" % (
        process or "unknown", port)


def findings_from_exposure(host: str, *, ss_text: str, firewall_text: str = "",
                           docker_text: str = "", now_iso: str):
    """Build one Finding per non-loopback listener with full attribution."""
    import vedax_ops_findings as F

    listeners = parse_ss(ss_text)
    firewall = _parse_firewall(firewall_text)
    docker = _docker_ports(docker_text)
    out: list[F.Finding] = []
    seen: set[tuple[int, str]] = set()
    for row in listeners:
        port = int(row["port"])
        if port <= 0 or _is_loopback(row["addr"]):
            continue
        key = (port, str(row["proto"]))
        if key in seen:
            continue
        seen.add(key)
        state, reason = classify_listener(row, firewall=firewall, docker_ports=docker)
        severity = ("medium" if state in (MISCONFIGURED, UNNECESSARY) else "low")
        # TCP keeps the historical id so existing snapshots/rescans still join;
        # UDP must carry the protocol or it would silently overwrite TCP in
        # ``rescan_delta``'s ``{finding_id: finding}`` map.
        port_key = ("port:%d" % port) if str(row["proto"]) == "tcp" else (
            "port:%d:%s" % (port, row["proto"]))
        out.append(F.Finding(
            finding_id=F.make_id(host, "exposure", port_key, "listen"),
            host=host,
            category="exposure",
            component="%s/%d" % (row["proto"], port),
            status=F.VULNERABLE if state in (MISCONFIGURED, UNNECESSARY) else F.UNKNOWN,
            severity=severity,
            source="ss -ltnp + nft/iptables",
            evidence="%s:%d %s (pid=%d) -> %s: %s" % (
                row["addr"], port, row["process"] or "unknown", row["pid"] or 0,
                state, reason),
            data_updated=now_iso,
            backport="NO",
            affected="YES" if state in (MISCONFIGURED, UNNECESSARY) else "UNKNOWN",
            remediable=False,
            risk="network",
            suggested_action=("review the bind/firewall for %s/%d; do not disable a "
                              "service that carries business traffic" % (row["proto"], port)),
            extra={
                "classification": state,
                "process": row["process"],
                "pid": row["pid"],
                "addr": row["addr"],
                "proto": row["proto"],
                "firewall_reachable": (None if not firewall.get("ok") else
                                       (int(port) in (firewall.get("allowed") or set()))),
                "container_port": int(port) in docker,
                "reason": reason,
            },
        ))
    return out


# --------------------------------------------------------------------------- dns


def dns_findings(host: str, *, ss_text: str, resolv_text: str, now_iso: str):
    """Loopback-only resolver -> no finding; public bind -> misconfiguration."""
    import vedax_ops_findings as F

    listeners = [row for row in parse_ss(ss_text) if int(row["port"]) == 53]
    findings: list[F.Finding] = []
    public = [row for row in listeners if not _is_loopback(row["addr"])]
    seen: set[tuple[str, int, str]] = set()
    for row in public:
        port = int(row["port"])
        key = (str(row["addr"]), port, str(row["proto"]))
        if key in seen:
            continue
        seen.add(key)
        # Same rule as ``findings_from_exposure``: TCP keeps the historical
        # ``addr:port`` id so pre-P3-6 snapshots still join in ``rescan_delta``;
        # UDP must carry the protocol or it would collide with TCP on the same
        # ``{finding_id: finding}`` key.
        resolver_key = ("%s:%d" % (row["addr"], port) if str(row["proto"]) == "tcp"
                        else "%s:%d/%s" % (row["addr"], port, row["proto"]))
        findings.append(F.Finding(
            finding_id=F.make_id(host, "dns", "resolver", resolver_key),
            host=host,
            category="config",
            component="dns/%s" % (row["process"] or "resolver"),
            status=F.VULNERABLE,
            severity="medium",
            source="ss -lunp/ltnp + resolv.conf",
            evidence="DNS resolver listening on %s:%d (%s)" % (
                row["addr"], row["port"], row["process"] or "unknown"),
            data_updated=now_iso,
            backport="NO",
            affected="YES",
            remediable=False,
            risk="network",
            suggested_action="bind the resolver to loopback or restrict it with the "
                             "firewall through a reviewed runbook",
            extra={"classification": MISCONFIGURED, "process": row["process"],
                   "proto": row["proto"]},
        ))
    coverage = {
        "engine": "dns",
        "status": F.VULNERABLE if public else F.FIXED,
        "reason": ("%d public resolver listener(s)" % len(public)) if public else
                  ("resolver bound to loopback only; resolv.conf=%s"
                   % (" ".join(_nameservers(resolv_text)) or "empty")),
        "findings": len(findings),
    }
    return findings, coverage


def _nameservers(resolv_text: str) -> list[str]:
    return [line.split()[1] for line in (resolv_text or "").splitlines()
            if line.strip().startswith("nameserver") and len(line.split()) > 1]
