"""Redact secrets the scanners may capture before they are stored or shown.

A security tool must not become a place where discovered secrets sit in clear text. Any
credential captured in a finding's evidence/description is replaced with `[REDACTED]`, or
`[REDACTED:<id>]` where the id is a RANDOM token (not derived from the secret) so two
occurrences of the same value can still be told apart without leaking anything about it.
Deriving the tag from the secret's own hash (as an earlier version did) leaks it: a short
sha256 prefix of a common password like "password" is trivially reversed by a dictionary.
"""
from __future__ import annotations

import re
import secrets as _secrets

from .models import Finding

# High-signal secret shapes. Order matters (longest/most specific first).
_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),                       # OpenAI-style
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                  # GitHub tokens
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),                         # Hugging Face
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),              # Slack
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                            # AWS access key id
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),                      # Google API key
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),  # JWT
    re.compile(r"\b(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{20,}"),  # Azure
    re.compile(r"(?i)\b(?:api[_-]?key|secret|passwd|password|token|authorization)\b\s*[:=]\s*[\"']?([A-Za-z0-9/+_\-]{8,})[\"']?"),
]
def redact(text: str) -> tuple[str, int]:
    """Return (scrubbed_text, count_redacted). Each distinct secret gets a random, non-reversible id so
    repeated occurrences match, but the tag reveals nothing about the value."""
    if not text:
        return text, 0
    count = 0
    ids: dict[str, str] = {}

    def _tag(secret: str) -> str:
        if secret not in ids:
            ids[secret] = _secrets.token_hex(3)  # random id, independent of the secret's content
        return f"[REDACTED:{ids[secret]}]"

    def _sub_full(m: re.Match) -> str:
        nonlocal count
        count += 1
        return _tag(m.group(0))

    def _sub_group(m: re.Match) -> str:
        nonlocal count
        count += 1
        # Replace ONLY the value (group 1) by its position, so a field name that happens to equal the
        # value (e.g. "password=password") keeps its name: "password=[REDACTED:..]".
        s, e = m.start(1) - m.start(0), m.end(1) - m.start(0)
        whole = m.group(0)
        return whole[:s] + _tag(m.group(1)) + whole[e:]

    out = text
    for pat in _PATTERNS[:-1]:
        out = pat.sub(_sub_full, out)
    out = _PATTERNS[-1].sub(_sub_group, out)  # keyword=value: keep the key, redact the value only
    return out, count


def scrub_findings(findings: list[Finding], log=lambda *_: None) -> int:
    """Redact secrets in every finding's evidence and description. Returns total redactions."""
    total = 0
    for f in findings:
        f.evidence, c1 = redact(f.evidence)
        f.description, c2 = redact(f.description)
        f.snippet, c3 = redact(f.snippet)  # a code snippet must never leak a live secret either
        total += c1 + c2 + c3
    if total:
        log(f"scrubbed {total} exposed secret value(s) from findings before storage")
    return total
