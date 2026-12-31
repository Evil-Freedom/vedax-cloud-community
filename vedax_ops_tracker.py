"""v3.16 B2 — Debian security-tracker enrichment for scan findings.

The ops scan asks debsecan for advisories. debsecan's ``--format detail`` does
not print urgency or the per-release fix state, so the scan used to report every
advisory as ``severity=unknown`` and could not tell "no fix exists" apart from
"a fix exists in bookworm-security".

The caller can supply a local Debian security tracker JSON document to
build_index. No download or scheduled refresh is performed in this module.

Nothing here guesses: a missing CVE, a missing release or an unparsable version
stays ``UNVERIFIED``/``unknown`` instead of defaulting to LOW.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Any, Iterable, Mapping

# P4-5 Y2: shared suggestion/binding helpers live in the findings layer so the
# scan, the tracker and both planners speak with one voice. findings imports
# only the stdlib, so this edge cannot cycle.
import vedax_ops_findings as _findings

INDEX_VERSION = 1
DEFAULT_RELEASE = "bookworm"
DEFAULT_INDEX = os.path.join(os.environ.get("VC_DATA", ".local"), "cve-index.json")

#: tracker urgency -> severity. ``unimportant`` is Debian's explicit "negligible"
#: and maps to ``info``; an unknown/absent urgency stays ``unknown``.
_URGENCY_SEVERITY = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "unimportant": "info",
    "not yet assigned": "unknown",
    "": "unknown",
    "n/a": "unknown",
}

#: tracker release status -> our six-state classification.
_CLASS = "classification"
VULNERABLE = "VULNERABLE"
FIX_AVAILABLE = "FIX_AVAILABLE"
NO_FIX_AVAILABLE = "NO_FIX_AVAILABLE"
NOT_AFFECTED = "NOT_AFFECTED"
ALREADY_FIXED = "ALREADY_FIXED"
UNVERIFIED = "UNVERIFIED"


# --------------------------------------------------------------------------- versions


def _epoch_key(value: str) -> tuple[int, str]:
    """Order decimal epochs without an unbounded int conversion."""
    if not value.isascii():
        value = "".join(str(int(ch)) for ch in value)
    digits = value.lstrip("0")
    return len(digits), digits


def _split_version(value: str) -> tuple[tuple[int, str], str, str]:
    raw = (value or "").strip()
    epoch = _epoch_key("")
    if ":" in raw:
        head, rest = raw.split(":", 1)
        if head.isdecimal():
            epoch, raw = _epoch_key(head), rest
    if "-" in raw:
        upstream, revision = raw.rsplit("-", 1)
    else:
        upstream, revision = raw, ""
    return epoch, upstream, revision


def _order(char: str) -> int:
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    if char == "~":
        return -1
    if char == "":
        return 0
    return ord(char) + 256


def _compare_part(left: str, right: str) -> int:
    """dpkg's non-numeric comparison: '~' sorts before everything, letters by ASCII."""
    i = j = 0
    while i < len(left) or j < len(right):
        while (i < len(left) and not left[i].isdigit()) or (j < len(right) and not right[j].isdigit()):
            a = left[i] if i < len(left) and not left[i].isdigit() else ""
            b = right[j] if j < len(right) and not right[j].isdigit() else ""
            if _order(a) != _order(b):
                return -1 if _order(a) < _order(b) else 1
            i += 1 if a else 0
            j += 1 if b else 0
        while i < len(left) and left[i] == "0":
            i += 1
        while j < len(right) and right[j] == "0":
            j += 1
        start_i, start_j = i, j
        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1
        a_num, b_num = left[start_i:i], right[start_j:j]
        if len(a_num) != len(b_num):
            return -1 if len(a_num) < len(b_num) else 1
        if a_num != b_num:
            return -1 if a_num < b_num else 1
    return 0


def compare_versions(left: str, right: str) -> int:
    """Return -1/0/1 comparing two Debian versions (dpkg semantics)."""
    le, lu, lr = _split_version(left)
    re_, ru, rr = _split_version(right)
    if le != re_:
        return -1 if le < re_ else 1
    result = _compare_part(lu, ru)
    if result:
        return result
    return _compare_part(lr, rr)


def pick_higher_version(left: str, right: str) -> str:
    """Return the higher Debian version (order-independent) or the non-empty one."""
    a = str(left or "").strip()
    b = str(right or "").strip()
    if not a:
        return b
    if not b:
        return a
    cmp = compare_versions(b, a)
    if cmp > 0:
        return b
    if cmp < 0:
        return a
    return min(a, b)


# --------------------------------------------------------------------------- index


def _replace_with_retry(source: str, target: str, *, attempts: int = 50) -> None:
    """``os.replace`` with bounded retry for the transient Windows share error.

    Windows refuses ``MoveFileEx`` while another writer/reader holds the target
    open; that is a short-lived sharing violation, not a permanent failure. The
    per-call temp file already guarantees no two writers share bytes, so
    retrying the rename is enough to serialize the publish step.
    """
    delay = 0.002
    for attempt in range(attempts):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 0.05)


def build_index(tracker_path: str, out_path: str, *,
                release: str = DEFAULT_RELEASE) -> dict[str, Any]:
    """Turn the raw tracker JSON into the compact index the scan reads."""
    with open(tracker_path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, Mapping):
        raise ValueError("tracker_not_mapping")
    rows: dict[str, dict[str, str]] = {}
    for package, cves in data.items():
        if not isinstance(cves, Mapping):
            continue
        for cve, meta in cves.items():
            if not isinstance(meta, Mapping):
                continue
            rel = ((meta.get("releases") or {}).get(release) or {})
            status = str(rel.get("status") or "")
            urgency = str(rel.get("urgency") or "")
            fixed = str(rel.get("fixed_version") or "")
            repos = rel.get("repositories") or {}
            sec_version = str(repos.get("%s-security" % release) or "")
            rows["%s|%s" % (package, cve)] = {
                "u": urgency,
                "s": status,
                "f": fixed,
                "v": sec_version,
                "o": str(meta.get("scope") or ""),
            }
    payload = {
        "meta": {
            "version": INDEX_VERSION,
            "release": release,
            "source": os.path.basename(tracker_path),
            "packages": len(data),
            "entries": len(rows),
        },
        "cves": rows,
    }
    directory = os.path.dirname(out_path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    # A per-call temp file (not ``out_path + ".tmp"``): concurrent builds of the
    # same index must never interleave bytes into one shared scratch path.
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=directory or ".",
                prefix=os.path.basename(out_path) + ".", suffix=".tmp",
                delete=False) as fh:
            tmp = fh.name
            json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        _replace_with_retry(tmp, out_path)
    except BaseException:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
        raise
    return payload["meta"]


def load_index(path: str = "") -> dict[str, Any] | None:
    """Load the compact index; a missing/corrupt file is ``None`` (never fatal)."""
    target = path or os.environ.get("VEDAX_CVE_INDEX") or DEFAULT_INDEX
    try:
        with open(target, encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, Mapping):
        return None
    meta = payload.get("meta")
    if not isinstance(meta, Mapping) or meta.get("version") != INDEX_VERSION:
        return None
    if not isinstance(payload.get("cves"), Mapping):
        return None
    return dict(payload)


# --------------------------------------------------------------------------- enrich


def _lookup(index: Mapping[str, Any] | None, package: str, cve: str) -> Mapping[str, str] | None:
    if not index or not package or not cve:
        return None
    return (index.get("cves") or {}).get("%s|%s" % (package, cve))


def classify(installed: str, record: Mapping[str, str] | None) -> tuple[str, str, str]:
    """(classification, severity, fixed_version) from one tracker record."""
    if not isinstance(record, Mapping):
        return UNVERIFIED, "unknown", ""
    status = str(record.get("s") or "")
    fixed = str(record.get("f") or "")
    urgency = str(record.get("u") or "")
    severity = _URGENCY_SEVERITY.get(urgency.lower(), "unknown")

    if status == "not-affected":
        return NOT_AFFECTED, severity, ""
    if status == "end-of-life":
        # EOL means "this release is no longer maintained": no fix will ever be
        # issued, so the package stays exposed. It must never become
        # NOT_AFFECTED/FALSE_POSITIVE, which would hide the vulnerability.
        return NO_FIX_AVAILABLE, severity, ""
    if status == "resolved" and fixed:
        for version in (installed, fixed):
            head, sep, _ = (version or "").strip().partition(":")
            if sep and head.isdigit() and not head.isdecimal():
                return UNVERIFIED, "unknown", ""
        if installed and compare_versions(installed, fixed) >= 0:
            return ALREADY_FIXED, severity, fixed
        return FIX_AVAILABLE, severity, fixed
    if status == "open":
        # Debian has no bookworm fix. A security-pocket version equal to the
        # installed one does not change that (it is the current, still-affected
        # package), so this stays NO_FIX_AVAILABLE rather than FIX_AVAILABLE.
        return NO_FIX_AVAILABLE, severity, ""
    if status in ("unimportant",):
        return NO_FIX_AVAILABLE, "info", ""
    return UNVERIFIED, severity, ""


def enrich_findings(findings: Iterable[Any], index: Mapping[str, Any] | None, *,
                    release: str = DEFAULT_RELEASE) -> dict[str, int]:
    """Apply tracker knowledge to package findings; returns classification counts.

    Only rows carrying a CVE and a package are touched. Anything the tracker does
    not know stays exactly as debsecan reported it (``unknown``), never LOW.
    """
    counts: dict[str, int] = {}
    target_release = str(release or DEFAULT_RELEASE)
    meta = index.get("meta") if isinstance(index, Mapping) else None
    index_release = str((meta or {}).get("release") or "")
    if index is None or index_release != target_release:
        # No usable tracker snapshot for THIS suite: the CVE rows are unproven,
        # but debsecan's own PATCH_AVAILABLE/VULNERABLE verdict (and
        # remediability) stays intact. This matches the scan orchestrator's
        # degradation path.
        #
        # P4-5 Y4 (SEC-P45-03): an index built for a different Debian release
        # is no snapshot at all — its fix/no-fix answers do not describe this
        # host's suite, so enrichment must not run on it. Both suites are
        # recorded as degradation evidence instead of a silent mismatch.
        for finding in findings:
            if getattr(finding, "category", "") != "package":
                continue
            if not getattr(finding, "cve", ""):
                continue
            finding.extra["classification"] = UNVERIFIED
            finding.extra["tracker_release"] = target_release
            finding.extra["tracker_index_release"] = index_release
            finding.extra["tracker_index_matched"] = False
            counts[UNVERIFIED] = counts.get(UNVERIFIED, 0) + 1
        return counts
    for finding in findings:
        if getattr(finding, "category", "") != "package":
            continue
        if not getattr(finding, "cve", ""):
            # apt-security rows carry no CVE and are already classified by suite
            # label; tracker knowledge does not apply.
            continue
        record = _lookup(index, getattr(finding, "component", ""), finding.cve)
        state, severity, fixed = classify(getattr(finding, "version", ""), record)
        finding.extra["classification"] = state
        finding.extra["tracker_release"] = release
        if record:
            finding.extra["urgency"] = str(record.get("u") or "")
            finding.extra["tracker_status"] = str(record.get("s") or "")
            if record.get("o"):
                finding.extra["scope"] = str(record.get("o"))
        counts[state] = counts.get(state, 0) + 1

        if severity != "unknown":
            finding.severity = severity
        if state == FIX_AVAILABLE:
            finding.status = "PATCH_AVAILABLE"
            finding.remediable = True
            finding.fixed_version = fixed
            finding.backport = "YES"
            # P4-5 Y2 (ARCH-P45-003): name the binary apt installs, not the
            # debsecan source package ("libzstd" is not installable; "zstd"
            # is). Multi-binary sources list every recorded binary.
            finding.suggested_action = _findings.suggested_upgrade_action(
                getattr(finding, "component", ""),
                (finding.extra or {}).get("packages") or [])
        elif state == ALREADY_FIXED:
            finding.status = "FIXED"
            finding.remediable = False
            finding.fixed_version = fixed
            finding.affected = "NO"
        elif state == NOT_AFFECTED:
            finding.status = "FALSE_POSITIVE"
            finding.remediable = False
            finding.affected = "NO"
        elif state == NO_FIX_AVAILABLE:
            finding.status = "VULNERABLE"
            finding.remediable = False
            finding.suggested_action = (
                "no fixed version in %s; apply compensating controls and track upstream" % release)
        else:  # UNVERIFIED
            finding.status = "UNKNOWN"
            finding.remediable = False
            finding.affected = "UNKNOWN"
    return counts
