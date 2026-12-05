"""Redaction for every PatchProof / SecureAI report writer (M18).

Findings, exploit evidence and patch diffs quote source code, and source
code can hold credentials (that is what CWE-798 findings are). Reports are
artifacts that get committed and shared, so secret values are masked before
anything is written: provider token shapes, string literals assigned to or
compared with sensitive names, and free-text "password is X" disclosures.
Same patterns as the AgentShield audit log's redaction.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "«redacted»"

_TOKEN_SHAPES = (
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)
_SENSITIVE_NAME = r"[A-Za-z_]*(?:secret|password|passwd|token|api_?key|credential|private_?key)[A-Za-z_0-9]*"
_QUOTE = r"(?:'|\"|&quot;|&#x27;|&#39;)"
# NAME = "value" / NAME == 'value' / "name": "value" (also HTML-escaped quotes)
_ASSIGNED = re.compile(
    rf"(?i)(\b{_SENSITIVE_NAME}{_QUOTE}?\s*(?:==|!=|=|:)\s*)({_QUOTE})(.+?)(\2)")
_FREE_TEXT = re.compile(
    r"(?i)\b(passwords?|passwd|passphrase|secret|api[_ -]?key|token)(\s+(?:is|was)\s+)([^\s,;\"'<]{3,})")
# Placeholders that are not secrets and are useful to keep readable.
_KEEP = {"", REDACTED}


def redact_text(text: str) -> str:
    if not isinstance(text, str) or not text:
        return text
    for pat in _TOKEN_SHAPES:
        text = pat.sub(REDACTED, text)

    def _assigned(m: re.Match) -> str:
        value = m.group(3)
        if value in _KEEP or value.startswith("os.") or value.startswith("{"):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(4)}"

    text = _ASSIGNED.sub(_assigned, text)
    return _FREE_TEXT.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)


def redact_obj(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v) for v in value]
    return value


def _selfcheck() -> None:
    planted = 'ADMIN_API_KEY = "fake-planted-cwe798-not-a-real-key"'
    assert "fake-planted" not in redact_text(planted), redact_text(planted)
    assert "hunter2" not in redact_text("my password is hunter2")
    assert "abc123" not in redact_text("if api_key != &quot;abc123&quot;:")
    assert redact_text("x = compute(a, b)") == "x = compute(a, b)"


_selfcheck()
