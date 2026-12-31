"""v3.12 decision-model advisory bridge.

Turns one VedaX :class:`vedax_ops_findings.Finding` into a ``state``/``questions``
payload for ``decision-model-preview`` and folds the structured answers back into
an advisory block.

Hard boundaries enforced here (and covered by tests):

* the model output is advisory only — it never sets ``status``, ``severity``,
  ``remediable`` or ``suggested_action`` on a Finding;
* no shell command and no ``fixed_version`` is ever produced from model output;
* an engine whose coverage is ``UNAVAILABLE``/``UNKNOWN``/``STALE`` is turned into
  ``insufficient_evidence`` deterministically, so "the scanner could not run" can
  never be read as "there is no vulnerability";
* low confidence is never turned into a classification.

The transport lives in the ``vedax-decision-engine`` Skill; this module is pure
and importable without network access so the backend suite can test it.
"""
from __future__ import annotations

import math
from typing import Any, Iterable, Mapping, Sequence

SCHEMA_VERSION = "vedax.decision.advisory/1"

CONFIDENCE_AUTO = 0.90
CONFIDENCE_REVIEW = 0.75

CLASSIFICATIONS = (
    "confirmed_vulnerability",
    "security_misconfiguration",
    "exposed_service",
    "informational",
    "false_positive_candidate",
    "insufficient_evidence",
)

RISK_LABELS = (
    "无明确安全风险：证据显示不受影响或已修复，或仅为信息项",
    "低风险：仅本地可利用，需要高权限或用户交互，且当前无公开利用",
    "中风险：可被认证用户或本地触发者利用，或暴露面有限，或证据部分缺失",
    "高风险：可远程利用且无需认证，或影响核心服务，或已有公开利用代码",
    "严重风险：可远程未认证利用并可导致提权或数据泄露，或已在生产暴露且无缓解",
)

REMEDIATION_PATHS = (
    "package_update_available",
    "configuration_fix_candidate",
    "mitigation_available",
    "no_fix_available",
    "more_evidence_required",
    "scanner_unavailable",
    "unknown",
)

NEXT_ACTIONS = (
    "collect_more_evidence",
    "investigate_related_services",
    "inspect_network_exposure",
    "prepare_remediation_plan",
    "verify_existing_fix",
    "escalate_for_review",
)

#: Finding statuses that mean "the state of this target is unproven".
UNPROVEN_STATUSES = frozenset({"UNAVAILABLE", "UNKNOWN", "STALE"})

#: remediation paths that assert something deterministic about a fix.
DETERMINISTIC_FIX_PATHS = frozenset({
    "package_update_available",
    "configuration_fix_candidate",
    "no_fix_available",
})

_STATE_KEYS = (
    "finding_id", "host", "category", "component", "status", "severity", "cve",
    "version", "fixed_version", "source", "risk", "backport", "affected",
    "remediable", "verify_state",
)


# --------------------------------------------------------------------------- state


def build_state(finding: Mapping[str, Any], *, coverage: Mapping[str, Any] | None = None,
                related: Sequence[Mapping[str, Any]] = (), evidence_chars: int = 300) -> dict:
    """Build the ``state`` payload: only fields the decision needs, evidence clipped."""
    item: dict[str, Any] = {}
    for key in _STATE_KEYS:
        if key in finding:
            item[key] = finding[key]
    item["evidence"] = str(finding.get("evidence") or "")[:evidence_chars]
    state: dict[str, Any] = {"finding": item}
    if coverage is not None:
        state["coverage"] = {
            "engine": coverage.get("engine"),
            "status": coverage.get("status"),
            "reason": str(coverage.get("reason") or "")[:200],
            "count": coverage.get("count"),
        }
    if related:
        state["related_findings"] = [
            {
                "finding_id": row.get("finding_id"),
                "cve": row.get("cve"),
                "component": row.get("component"),
                "status": row.get("status"),
                "host": row.get("host"),
            }
            for row in related[:8]
        ]
    return state


def _coverage_engine(source: str) -> str:
    """Canonical coverage engine name for a real ``Finding.source`` string.

    The scanners label their source with the command they ran
    (``"apt list --upgradable#bookworm-security"``, ``"ss -ltnp"``), not with the
    coverage engine id, so the label has to be mapped before it can be joined
    with the ``coverage`` list.
    """
    text = (source or "").strip()
    lowered = text.lower()
    if lowered.startswith("debsecan"):
        return "debsecan"
    # Check the resolver source before the generic listener source: it contains
    # "ss -ltnp" as a substring but is the DNS engine's evidence.
    if "resolv.conf" in lowered or lowered.startswith("dns"):
        return "dns"
    if lowered.startswith(("apt list", "apt-cache", "apt_security")):
        return "apt_security"
    if lowered.startswith(("pip-audit", "python_audit")):
        return "python_audit"
    if lowered.startswith("lynis"):
        return "lynis"
    if lowered.startswith(("ss -ltnp", "getent passwd", "config")):
        return "config"
    return text.split(":", 1)[0].strip()


def coverage_for(finding: Mapping[str, Any],
                 coverage_rows: Iterable[Mapping[str, Any]]) -> dict | None:
    """Pick the coverage row that owns this Finding's engine.

    ``source`` is written as ``"debsecan:bookworm#detail"`` or
    ``"apt list --upgradable#bookworm-security"``; :func:`_coverage_engine`
    normalizes it to the engine id used by the coverage rows.
    """
    engine = _coverage_engine(str(finding.get("source") or ""))
    if not engine:
        return None
    for row in coverage_rows or ():
        if str(row.get("engine") or "") == engine:
            return dict(row)
    return None


# ----------------------------------------------------------------------- questions


def build_questions(finding: Mapping[str, Any], state: Mapping[str, Any]) -> dict:
    """The five independent judgements for one Finding, in a single request."""
    has_scanner = bool(state.get("coverage")) or finding.get("category") not in ("package", "python", "node")
    scanner_note = (
        "coverage 显示该扫描引擎实际运行且状态不是 UNAVAILABLE/UNKNOWN/STALE"
        if has_scanner
        else "没有可用的扫描覆盖记录"
    )
    return {
        "classify": {
            "type": "choice",
            "instructions": (
                "判断这条 Finding 的类别。扫描器结果为 UNAVAILABLE/UNKNOWN/STALE "
                "表示无法确定，不得当作不存在漏洞。"
            ),
            "criteria": {
                "confirmed_vulnerability": (
                    "cve 非空，status 为 VULNERABLE 或 PATCH_AVAILABLE，且 " + scanner_note
                ),
                "security_misconfiguration": (
                    "无 CVE 关联，category 为 config 且来源为配置检查，evidence 指明具体"
                    "配置项与不合规原因"
                ),
                "exposed_service": (
                    "category 为 exposure 或来源为端口/监听检查，evidence 显示服务监听在"
                    "非回环地址"
                ),
                "informational": "无 CVE、无配置不合规、无对外暴露，仅为版本或信息类提示",
                "false_positive_candidate": (
                    "存在明确反证：已安装版本等于或高于 fixed_version、affected 为 NO，"
                    "或 backport 为 NO 且 evidence 说明不受影响"
                ),
                "insufficient_evidence": (
                    "缺少 CVE 关联、版本信息或扫描器结果之一，无法归入上述任何一类"
                ),
            },
        },
        "risk": {
            "type": "score",
            "instructions": (
                "按 0-4 评估该 Finding 的实际安全风险。综合 CVE 严重性、资产重要性、"
                "是否可远程利用、网络暴露面、修复可用性与证据完整性；不要只照抄 CVSS。"
            ),
            "criteria": list(RISK_LABELS),
        },
        "evidence": {
            "type": "noul",
            "instructions": (
                "现有证据是否足以支撑一个确定性的修复结论？只有同时具备真实扫描结果、"
                "受影响软件包与版本、CVE 关联依据才回答 true；缺任一项或扫描器未运行"
                "回答 false。"
            ),
            "criteria": {
                "true": "扫描结果、软件包版本与 CVE 关联三者齐备，可支撑确定性结论",
                "false": "缺扫描结果、缺版本或无法建立 CVE 关联，结论必须保守",
            },
        },
        "remediation": {
            "type": "choice",
            "instructions": (
                "根据已有证据选择修复路径。不得推测不存在的修复版本或修复命令。"
            ),
            "criteria": {
                "package_update_available": (
                    "fixed_version 非空，或 evidence 明确说明所选 suite 提供修复版本"
                ),
                "configuration_fix_candidate": (
                    "无 CVE，属于配置项不合规，且 evidence 指明需要改动的配置项"
                ),
                "mitigation_available": (
                    "无可用软件包修复，但 evidence 支持通过关闭服务或限制访问降低风险"
                ),
                "no_fix_available": (
                    "证据显示当前 suite 无修复版本，且没有可行的缓解措施"
                ),
                "more_evidence_required": (
                    "证据不足以判断是否存在修复：缺版本、缺 CVE 关联或缺扫描结果"
                ),
                "scanner_unavailable": (
                    "coverage 显示对应扫描引擎为 UNAVAILABLE/UNKNOWN/STALE，"
                    "必须重新扫描后再判断"
                ),
                "unknown": "以上都不符合",
            },
        },
        "next_action": {
            "type": "choice",
            "instructions": (
                "选择主 Agent 下一步应执行的调查动作。该动作只是建议，不代表已获得执行授权。"
            ),
            "criteria": {
                "collect_more_evidence": "缺少版本、CVE 关联或扫描结果，需要补充采集",
                "investigate_related_services": (
                    "同一主机存在相同软件包或相同 CVE 的关联 Finding，"
                    "或依赖服务可能一并受影响"
                ),
                "inspect_network_exposure": (
                    "存在服务监听或暴露面信息不足，需要确认是否可从外部访问"
                ),
                "prepare_remediation_plan": (
                    "证据充分且存在可用修复，需要制定分级修复计划（执行仍需人工授权）"
                ),
                "verify_existing_fix": (
                    "status 为 FIXED 或已安装 fixed_version，需要复核修复是否真正生效"
                ),
                "escalate_for_review": (
                    "风险评分为 3-4，或分类与评分存在冲突，需要人工复核后再行动"
                ),
            },
        },
    }


def build_request(finding: Mapping[str, Any], *, coverage_rows: Sequence[Mapping[str, Any]] = (),
                  related: Sequence[Mapping[str, Any]] = (),
                  include: Sequence[str] | None = None) -> dict:
    """Full request body for ``POST /compatible-mode/v1/systemone``."""
    coverage = coverage_for(finding, coverage_rows)
    state = build_state(finding, coverage=coverage, related=related)
    questions = build_questions(finding, state)
    if include:
        unknown = [name for name in include if name not in questions]
        if unknown:
            raise ValueError("unknown question(s): %s" % ", ".join(unknown))
        questions = {name: questions[name] for name in include}
    return {"model": "decision-model-preview", "state": state, "questions": questions}


# ---------------------------------------------------------------------- validation


def _finite_number(value: Any) -> float | None:
    """``float(value)`` for a real finite number; ``None`` for bool/NaN/inf/other.

    ``bool`` is rejected explicitly: ``isinstance(True, int)`` is true, so a
    ``true``/``false`` JSON value would otherwise pass every numeric bound check
    as ``1``/``0``.
    """
    if isinstance(value, bool):
        return None
    if not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        # A JSON integer such as ``10**400`` is a legal payload but cannot be
        # represented as a float; it must fail closed as a validation problem.
        return None
    return number if math.isfinite(number) else None


def _bad_unit_values(probs: Mapping[str, Any]) -> list[Any]:
    """Keys of ``probs`` whose value is not a finite number in ``[0, 1]``.

    The ``_finite_number`` result is reused for the bound check: converting the
    raw payload again would raise ``OverflowError`` on a legal JSON integer such
    as ``10**400``.
    """
    bad: list[Any] = []
    for key, value in probs.items():
        number = _finite_number(value)
        if number is None or not 0.0 <= number <= 1.0:
            bad.append(key)
    return bad


def validate_answers(questions: Mapping[str, Any], answers: Mapping[str, Any]) -> list[str]:
    """Return a list of contract violations; empty means the payload is usable."""
    problems: list[str] = []
    if not isinstance(answers, Mapping):
        return ["answers is not an object"]
    missing = [name for name in questions if name not in answers]
    extra = [name for name in answers if name not in questions]
    if missing:
        problems.append("missing answers: %s" % ", ".join(sorted(missing)))
    if extra:
        problems.append("unexpected answers: %s" % ", ".join(sorted(extra)))
    for name, question in questions.items():
        answer = answers.get(name)
        if not isinstance(answer, Mapping):
            if name in answers:
                problems.append("%s: answer is not an object" % name)
            continue
        kind = question.get("type")
        if answer.get("type") not in (None, kind):
            problems.append("%s: type %r != requested %r" % (name, answer.get("type"), kind))
        if kind == "choice":
            criteria = question.get("criteria") or {}
            choice = answer.get("choice")
            if choice not in criteria:
                problems.append("%s: choice %r outside criteria" % (name, choice))
            probs = answer.get("probabilities")
            if not isinstance(probs, Mapping):
                problems.append("%s: probabilities missing" % name)
            else:
                unknown = [key for key in probs if key not in criteria]
                if unknown:
                    problems.append("%s: probabilities has unknown keys %s" % (name, sorted(unknown)))
                bad_values = _bad_unit_values(probs)
                if bad_values:
                    problems.append("%s: probabilities values %s outside 0-1"
                                    % (name, sorted(str(key) for key in bad_values)))
                total = sum(_finite_number(v) or 0.0 for v in probs.values())
                if abs(total - 1.0) > 0.02:
                    problems.append("%s: probabilities sum %.3f" % (name, total))
            confidence = answer.get("confidence")
            if confidence is not None:
                number = _finite_number(confidence)
                if number is None or not 0.0 <= number <= 1.0:
                    problems.append("%s: confidence %r outside 0-1" % (name, confidence))
        elif kind == "score":
            score = answer.get("score")
            number = _finite_number(score)
            if number is None or not 0.0 <= number <= 4.0:
                problems.append("%s: score %r outside 0-4" % (name, score))
            probs = answer.get("probabilities")
            if probs is not None:
                levels = question.get("criteria") or []
                if not isinstance(probs, Mapping):
                    problems.append("%s: probabilities is not an object" % name)
                else:
                    allowed = {str(i) for i in range(len(levels))}
                    unknown = [key for key in probs if key not in allowed]
                    if unknown:
                        problems.append("%s: probabilities has unknown levels %s"
                                        % (name, sorted(unknown)))
                    bad_values = _bad_unit_values(probs)
                    if bad_values:
                        problems.append("%s: probabilities values %s outside 0-1"
                                        % (name, sorted(str(key) for key in bad_values)))
                    total = sum(_finite_number(v) or 0.0 for v in probs.values())
                    if abs(total - 1.0) > 0.02:
                        problems.append("%s: probabilities sum %.3f" % (name, total))
            confidence = answer.get("confidence")
            if confidence is not None:
                number = _finite_number(confidence)
                if number is None or not 0.0 <= number <= 1.0:
                    problems.append("%s: confidence %r outside 0-1" % (name, confidence))
        elif kind == "noul":
            value = answer.get("noul")
            number = _finite_number(value)
            if number is None or not 0.0 <= number <= 1.0:
                problems.append("%s: noul %r outside 0-1" % (name, value))
    return problems


def _probability_for(answer: Mapping[str, Any], choice: str) -> float | None:
    probs = answer.get("probabilities")
    if isinstance(probs, Mapping):
        value = probs.get(choice)
        number = _finite_number(value)
        if number is not None:
            return number
    return None


def confidence_tier(value: float | None) -> str:
    if value is None:
        return "needs_investigation"
    if value >= CONFIDENCE_AUTO:
        return "auto_accepted"
    if value >= CONFIDENCE_REVIEW:
        return "needs_review"
    return "needs_investigation"


def _conflicts(findings: Mapping[str, Any]) -> list[str]:
    """Deterministic corrections applied on top of the model's answers."""
    notes: list[str] = []
    category = findings.get("classification_raw")
    risk = findings.get("risk_score")
    remediation = findings.get("remediation_path")
    evidence = findings.get("evidence_sufficiency")

    if category == "insufficient_evidence" and remediation not in ("more_evidence_required", "scanner_unavailable"):
        findings["remediation_path"] = "more_evidence_required"
        notes.append("insufficient_evidence forces remediation=more_evidence_required")

    if risk is not None and risk >= 3 and category in ("informational", "false_positive_candidate"):
        findings["classification_raw"] = "insufficient_evidence"
        findings["next_action"] = "escalate_for_review"
        notes.append("high risk conflicts with a benign category; kept the conservative side")

    if remediation in DETERMINISTIC_FIX_PATHS and evidence is not None and evidence < CONFIDENCE_REVIEW:
        findings["remediation_path"] = "more_evidence_required"
        notes.append("deterministic fix path dropped: evidence sufficiency below %.2f" % CONFIDENCE_REVIEW)

    if findings.get("remediation_path") == "package_update_available" and not findings.get("fixed_version"):
        if "fix is available" not in str(findings.get("evidence_text") or "").lower():
            findings["remediation_path"] = "more_evidence_required"
            notes.append("package_update_available rejected: no fixed_version and no suite-fix evidence")

    if (findings.get("classification_raw") == "insufficient_evidence"
            and findings.get("next_action") != "escalate_for_review"):
        findings["next_action"] = "collect_more_evidence"

    return notes


def assess(finding: Mapping[str, Any], response: Mapping[str, Any], *,
           questions: Mapping[str, Any], scan_id: str = "", now_iso: str = "",
           coverage_rows: Sequence[Mapping[str, Any]] = (),
           latency_ms: float | None = None) -> dict:
    """Fold a validated API response into an advisory record.

    ``response`` is the parsed JSON body (``request_id``/``answers``/``usage``).
    """
    answers = response.get("answers") or {}
    problems = validate_answers(questions, answers)
    if problems:
        return {
            "schema": SCHEMA_VERSION,
            "decision_status": "INVALID_RESPONSE",
            "problems": problems,
            "request_id": response.get("request_id", ""),
            "model": response.get("model", ""),
            "finding_id": finding.get("finding_id", ""),
            "scan_id": scan_id,
            "advisory_only": True,
            "authoritative": False,
        }

    classify = answers.get("classify") or {}
    risk = answers.get("risk") or {}
    evidence = answers.get("evidence") or {}
    remediation = answers.get("remediation") or {}
    nxt = answers.get("next_action") or {}

    raw_confidence = _finite_number(classify.get("confidence"))
    choice_probability = _probability_for(classify, str(classify.get("choice")))
    # Neither number is calibrated, so keep the smaller one: the conservative read.
    effective = None
    if raw_confidence is not None and choice_probability is not None:
        effective = min(raw_confidence, choice_probability)
    elif raw_confidence is not None:
        effective = raw_confidence
    tier = confidence_tier(effective)

    evidence_value = _finite_number(evidence.get("noul"))

    score_raw = _finite_number(risk.get("score"))
    score = int(math.floor(score_raw + 0.5)) if score_raw is not None else None

    coverage = coverage_for(finding, coverage_rows)
    findings: dict[str, Any] = {
        "classification_raw": classify.get("choice"),
        "risk_score": score,
        "evidence_sufficiency": evidence_value,
        "remediation_path": remediation.get("choice"),
        "next_action": nxt.get("choice"),
        "fixed_version": finding.get("fixed_version") or "",
        "evidence_text": finding.get("evidence") or "",
    }
    notes = _conflicts(findings)

    coverage_status = str((coverage or {}).get("status") or "").upper()
    scanner_unavailable = coverage_status in UNPROVEN_STATUSES or (
        finding.get("category") in ("package", "python", "node") and coverage is None
    )
    if scanner_unavailable:
        findings["classification_raw"] = "insufficient_evidence"
        findings["remediation_path"] = "scanner_unavailable"
        findings["next_action"] = "collect_more_evidence"
        if findings["risk_score"] is None or findings["risk_score"] < 2:
            findings["risk_score"] = 2
        notes.append("scanner coverage is %s: forced insufficient_evidence, risk floor 2"
                     % (coverage_status or "absent"))

    if tier == "needs_investigation":
        classification = None
        findings["next_action"] = "collect_more_evidence"
        # A low-confidence verdict cannot keep asserting a deterministic fix:
        # "we are not sure this is the issue" and "a package fix is available"
        # must never appear together.
        if findings["remediation_path"] in DETERMINISTIC_FIX_PATHS:
            findings["remediation_path"] = "more_evidence_required"
            notes.append("deterministic remediation path dropped: classification confidence "
                         "is below the review threshold")
    else:
        classification = findings["classification_raw"]

    if tier == "needs_review" and findings["next_action"] == "prepare_remediation_plan":
        findings["next_action"] = "escalate_for_review"
        notes.append("remediation plan deferred: classification confidence needs review")

    usage = response.get("usage") or {}
    record = {
        "schema": SCHEMA_VERSION,
        "decision_status": "OK",
        "advisory_only": True,
        "authoritative": False,
        "request_id": response.get("request_id", ""),
        "model": response.get("model", ""),
        "model_version": response.get("model", ""),
        "finding_id": finding.get("finding_id", ""),
        "scan_id": scan_id,
        "host": finding.get("host", ""),
        "executed_at": now_iso,
        "latency_ms": latency_ms if latency_ms is not None else response.get("latency_ms"),
        "input_tokens": usage.get("input_tokens"),
        "credits": "unavailable",
        "classification": classification,
        "classification_raw": findings["classification_raw"],
        "classification_confidence": raw_confidence,
        "classification_probability": choice_probability,
        "effective_confidence": effective,
        "confidence_tier": tier,
        "risk_score": findings["risk_score"],
        "risk_score_raw": round(score_raw, 3) if score_raw is not None else None,
        "evidence_sufficiency": evidence_value,
        "evidence_status": confidence_tier(evidence_value),
        "remediation_path": findings["remediation_path"],
        "next_action": findings["next_action"],
        "corrections": notes,
        "answers": {name: answers.get(name) for name in questions},
    }
    return record


def advisory_for_ui(record: Mapping[str, Any]) -> dict:
    """The block the mobile/web UI may render — labelled as a model judgement."""
    status = record.get("decision_status")
    if status != "OK":
        return {
            "decision_status": status or "UNAVAILABLE",
            "advisory_only": True,
            "authoritative": False,
            "label": "决策模型不可用，以下判断未生成",
        }
    tier = record.get("confidence_tier")
    confidence = record.get("effective_confidence")
    risk_score = record.get("risk_score")
    risk_label = None
    if (isinstance(risk_score, int) and not isinstance(risk_score, bool)
            and 0 <= risk_score < len(RISK_LABELS)):
        risk_label = RISK_LABELS[risk_score]
    return {
        "decision_status": "OK",
        "advisory_only": True,
        "authoritative": False,
        "label": "AI 判断（非已验证事实）",
        "request_id": record.get("request_id"),
        "classification": record.get("classification"),
        "classification_pending": record.get("classification") is None,
        "risk_score": record.get("risk_score"),
        "risk_label": risk_label,
        "evidence_sufficiency": record.get("evidence_sufficiency"),
        "confidence": confidence,
        "confidence_tier": tier,
        "next_action": record.get("next_action"),
        "remediation_path": record.get("remediation_path"),
        "model": record.get("model"),
        "executed_at": record.get("executed_at"),
        "corrections": list(record.get("corrections") or []),
    }


def attach_advisory(finding: Mapping[str, Any], record: Mapping[str, Any]) -> dict:
    """Return a copy of the Finding with an advisory block; never mutates authority fields."""
    out = dict(finding)
    out["decision_advisory"] = advisory_for_ui(record)
    return out


def unavailable_advisory(reason: str, *, finding_id: str = "", scan_id: str = "") -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "decision_status": "UNAVAILABLE",
        "detail": str(reason)[:200],
        "finding_id": finding_id,
        "scan_id": scan_id,
        "advisory_only": True,
        "authoritative": False,
    }
