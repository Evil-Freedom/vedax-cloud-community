"""Single source of truth for secret redaction in free-form text (v3.9.1).

Free-form messages and structured fields both need filtering. Apply the
matching helper before logging, indexing or sharing untrusted text.

The matcher is deliberately narrow on the *left* side: a key must look like an
identifier that ends with a known sensitive word, followed by ``=`` / ``:``.
Prose such as "password reset requested" is therefore left untouched, while
``password: ...``, ``?auth_token=...``, ``"session_id":"..."`` and
``x-api-key: ...`` are all redacted by value (the key name stays readable so
operators can still see *what* was hidden).
"""

from __future__ import annotations

import re
from typing import Any

_REDACTED = "<redacted>"

# `user_password`, `auth_token`, `session_id`, `x-api-key`, `client.secret`, ...
_KEY = (
    r"(?:[A-Za-z0-9]+[_.\-])*"
    r"(?:passw(?:or)?d|passwd|pwd|secret|token|api[_.\-]?key|apikey|"
    r"session[_.\-]?id|sessionid|auth[_.\-]?code|cookie|authorization|"
    r"private[_.\-]?key|client[_.\-]?secret|access[_.\-]?key|credential|"
    r"sig|signature|hmac)"
)

_ASSIGN_RE = re.compile(
    r"(?P<key>(?<![A-Za-z0-9_.\-])" + _KEY + r")(?![A-Za-z0-9])"
    r"(?P<sep>\s*[\"']?\s*(?:=|:|%3D|%3A)\s*)"
    r"(?P<val>\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^\s,&;'\"\)\]}\n]+)",
    re.IGNORECASE,
)

_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}")
# `Authorization: Basic <b64>` would otherwise leave the payload visible: the
# generic assignment rule stops at the scheme word.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization\s*[\"']?\s*:\s*[\"']?)"
    r"(basic|digest|negotiate|ntlm|bearer|token)\s+[A-Za-z0-9._~+/=\-]{4,}"
)
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.S,
)
_URL_CRED_RE = re.compile(r"(?i)\b(https?://)([^/\s:@]{1,64}):([^/\s@]{1,128})@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{8,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|xox[abposr]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    # P5-1 MCP device/pairing credentials: values only, never a bare ``key``
    # in ``_KEY`` (that would mask legitimate business ``{"key": ...}`` fields).
    r"|vmcp_[A-Za-z0-9_\-]{16,}"
    r"|vpair_[A-Za-z0-9_\-]{16,}"
    r"|\d{6,12}:[A-Za-z0-9_\-]{20,})\b"
)
_LONG_URL_RE = re.compile(r"https?://\S+")  # kept for callers that opt in
_SENSITIVE_KEY_RE = re.compile(r"^\s*[\"']?" + _KEY + r"[\"']?\s*$", re.IGNORECASE)


def is_sensitive_key(key: Any) -> bool:
    return bool(_SENSITIVE_KEY_RE.match(str(key)))


def _replace_assignment(match: re.Match[str]) -> str:
    value = match.group("val")
    quote = value[0] if value[:1] in ("'", '"') else ""
    return match.group("key") + match.group("sep") + quote + _REDACTED + quote


def redact_text(text: Any, limit: int | None = None) -> str:
    """Redact secrets in a string. Non-strings are stringified first."""
    s = "" if text is None else str(text)
    # Scheme-level shapes first: an `Authorization: Bearer ...` header would
    # otherwise be matched by the generic assignment rule and leave the token.
    s = _PEM_RE.sub("<redacted-private-key>", s)
    s = _AUTH_SCHEME_RE.sub(r"\1\2 " + _REDACTED, s)
    s = _BEARER_RE.sub("Bearer " + _REDACTED, s)
    s = _URL_CRED_RE.sub(r"\1" + _REDACTED + "@", s)
    s = _JWT_RE.sub(_REDACTED, s)
    s = _PROVIDER_TOKEN_RE.sub(_REDACTED, s)
    s = _ASSIGN_RE.sub(_replace_assignment, s)
    if limit is not None:
        s = s[: int(limit)]
    return s


def redact_obj(obj: Any, limit: int | None = None) -> Any:
    """Redact every string inside a JSON-like structure, keys included."""
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            # A credential-shaped key (a token used as a mapping key, e.g.
            # ``{"vmcp_…": {...}}``) is never echoed: both the key and its value
            # collapse to the fixed marker. A normal business key is untouched.
            if isinstance(key, str) and _PROVIDER_TOKEN_RE.search(key):
                out[_REDACTED] = _REDACTED
                continue
            if is_sensitive_key(key):
                out[key] = _REDACTED
            else:
                out[key] = redact_obj(value, limit)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_obj(item, limit) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj, limit)
    return obj
