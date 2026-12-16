"""Offline assistant — answers the common questions with no LLM configured.

The in-app chatbot (VulnGuard) prefers a configured LLM, but many deployments run with
LLM_PROVIDER=none (air-gapped, no key, model still downloading). Rather than reply "no model
configured", this module answers the questions people actually ask — grounded in the current
scan result and the security knowledge base — so the assistant is useful out of the box.

An LLM, when available, still takes over for free-form reasoning; this is the floor, not the ceiling.
"""
from __future__ import annotations

import re

from .rag import get_kb

_FP = re.compile(r"(false.?positive|\bfp\b|\bnoise\b|not real|really (a )?(bug|issue|vuln)|how accurate|trust)", re.I)
_FIX = re.compile(r"(fix first|prioriti|most (critical|important|severe|dangerous)|what should i (do|fix)|where (do|should) i start|biggest risk|worst)", re.I)
_SUMMARY = re.compile(r"(summar|overview|what did you find|\bresults?\b|how many|how bad|risk level|posture|rundown|tl;?dr)", re.I)
_COMPLIANCE = re.compile(r"(audit|compl|iso ?27001|pci|soc ?2|nist|cis|gdpr|hipaa|asvs|framework|control|standard|certif|gap)", re.I)
_CONCEPT = re.compile(r"(what is|what'?s|explain|how does|tell me about|define|meaning of|difference between)", re.I)
_COUNT_ORDER = ("critical", "high", "medium", "low", "info")


def _fmt_counts(counts: dict) -> str:
    parts = [f"{counts.get(k, 0)} {k}" for k in _COUNT_ORDER if counts.get(k)]
    return ", ".join(parts) if parts else "no open findings"


def _open(result: dict) -> list[dict]:
    return [f for f in result.get("findings", []) if f.get("status") == "open"]


def _loc(f: dict) -> str:
    l = f.get("location", {}) or {}
    if l.get("file"):
        return f"{l['file']}:{l['line']}" if l.get("line") else l["file"]
    return l.get("url") or l.get("host") or l.get("component") or ""


def _top(result: dict, n: int = 6) -> list[dict]:
    return sorted(_open(result), key=lambda f: -(f.get("risk_score") or 0))[:n]


def _kb_answer(message: str, n: int = 3) -> tuple[str, list[str]]:
    hits = get_kb().search(message, n)
    if not hits:
        return "", []
    blocks = [f"**{c.heading}**\n\n{c.text}" for _, c in hits]
    return "\n\n".join(blocks), [c.heading for _, c in hits]


def _summary(result: dict) -> str:
    s = result.get("summary", {})
    meta = result.get("meta", {})
    acc = s.get("accuracy", {}) or {}
    conf = acc.get("confidence", {}) or {}
    lines = [f"**Scan of `{meta.get('target', 'your target')}`** — overall risk: **{str(s.get('risk', 'n/a')).upper()}**.",
             "", f"- Open findings: **{_fmt_counts(s.get('counts', {}))}**"]
    if acc:
        sc = acc.get("scan_confidence", acc.get("mean_confidence"))
        lines.append(f"- Scan confidence: **{sc}%**{(' (' + conf.get('band') + ')') if conf.get('band') else ''}, "
                     f"with {acc.get('flagged_false_positives', 0)} finding(s) filtered as likely false positives")
    top = _top(result, 5)
    if top:
        lines += ["", "**Top issues to look at:**"]
        lines += [f"{i+1}. **{f['title']}** — {f['severity']} · `{_loc(f)}`" for i, f in enumerate(top)]
    lines += ["", "Ask me *“what should I fix first?”*, *“which are false positives?”*, or about any finding by name."]
    return "\n".join(lines)


def _false_positives(result: dict) -> str:
    fps = [f for f in result.get("findings", []) if f.get("status") != "open" or f.get("verdict") == "false_positive"]
    if not fps:
        return ("No findings were flagged as likely false positives in this scan — every open finding passed triage. "
                "Open any finding to see its confidence score and the exact signals behind it, and confirm or dismiss it.")
    lines = [f"**{len(fps)} finding(s) were triaged as likely false positives** and are hidden by default:", ""]
    for f in fps[:12]:
        why = f.get("triage_note") or "scored low on the confidence model (tool reliability, corroboration, context)"
        lines.append(f"- **{f['title']}** (`{_loc(f)}`) — {why}")
    lines += ["", "Tick *“show false positives”* in the findings filter to see them, and confirm/dismiss any to teach the model."]
    return "\n".join(lines)


def _prioritise(result: dict) -> str:
    top = _top(result, 6)
    if not top:
        return "There are no open findings to prioritise — this scan is clean. 🎉"
    lines = ["**Fix these first** (ranked by severity, exploitability and confidence):", ""]
    for i, f in enumerate(top):
        fix = (f.get("remediation") or f.get("guidance") or "See the finding's remediation guidance.").strip()
        fix = re.sub(r"\s+", " ", fix)[:220]
        kev = " ⚠️ known exploited (CISA KEV)" if f.get("kev") else ""
        lines += [f"**{i+1}. {f['title']}** — {f['severity']} · `{_loc(f)}`{kev}",
                  f"   - Fix: {fix}", ""]
    lines.append("For code/dependency/IaC findings you can open the finding and hit **🔧 Fix this finding** to patch it in the tool.")
    return "\n".join(lines)


def _compliance(result: dict, message: str) -> str:
    audit = result.get("audit", {}) or {}
    if not audit:
        return ("I don't have a compliance audit for this scan yet. Run a scan and open the **Audit** tab to assess "
                "ISO 27001, PCI DSS, SOC 2, NIST CSF, CIS, GDPR and HIPAA posture.")
    # focus on a named framework if the user mentioned one
    want = None
    for name in audit:
        if name.lower().split()[0] in message.lower() or name.lower() in message.lower():
            want = name
            break
    items = [(want, audit[want])] if want else sorted(audit.items(), key=lambda kv: (kv[1].get("score") if kv[1].get("score") is not None else 999))
    lines = [f"**Compliance posture** for `{result.get('meta', {}).get('target', 'your target')}`:", ""]
    for name, a in items[:8 if not want else 1]:
        score = a.get("score")
        lines.append(f"- **{name}** — {('%d%%' % score) if score is not None else 'not assessed'}, "
                     f"posture *{a.get('posture', 'unknown')}*, {a.get('gaps', 0)} gap(s) of {a.get('total', '?')} controls")
    kb, _ = _kb_answer(message, 2)
    if kb:
        lines += ["", "**From the knowledge base:**", "", kb]
    lines += ["", "Open the **Audit** tab for the full control-by-control breakdown and evidence."]
    return "\n".join(lines)


def _find_named_finding(result: dict, message: str) -> dict | None:
    """Match a finding the user named, by overlapping significant words in its title."""
    m = message.lower()
    best, best_score = None, 0
    for f in result.get("findings", []):
        words = [w for w in re.findall(r"[a-z0-9]{4,}", f["title"].lower()) if w not in ("with", "that", "this", "from")]
        hits = sum(1 for w in set(words) if w in m)
        if hits > best_score:
            best, best_score = f, hits
    return best if best_score >= 2 else None


def _explain_finding(f: dict) -> str:
    lines = [f"**{f['title']}** — {f['severity']} severity · `{_loc(f)}`", ""]
    if f.get("description"):
        lines += [f["description"].strip(), ""]
    if f.get("snippet"):
        lines += ["```", f["snippet"], "```", ""]
    fix = f.get("remediation") or f.get("guidance")
    if fix:
        lines += ["**How to fix:**", re.sub(r"\s+", " ", fix).strip()[:600], ""]
    ids = f.get("cwe", []) + f.get("owasp", []) + f.get("owasp_llm", [])
    if ids:
        lines.append("Maps to: " + ", ".join(ids))
    if f.get("status") == "open" and f.get("category") in ("code", "secret", "dependency", "iac"):
        lines += ["", "Open this finding in the list and click **🔧 Fix this finding** to patch it automatically."]
    return "\n".join(lines)


def offline_answer(message: str, result: dict | None) -> tuple[str, list[str]]:
    """Answer without an LLM. Returns (markdown_answer, source_headings)."""
    msg = (message or "").strip()
    if not msg:
        return "Ask me about your findings, false positives, how to fix something, or your compliance posture.", []

    # scan-grounded intents (only when a scan is in context)
    if result:
        if _COMPLIANCE.search(msg):
            return _compliance(result, msg), []
        if _FP.search(msg):
            return _false_positives(result), []
        if _FIX.search(msg):
            return _prioritise(result), []
        named = _find_named_finding(result, msg)
        if named and (_CONCEPT.search(msg) or _FIX.search(msg) or "fix" in msg.lower() or len(msg.split()) <= 8):
            return _explain_finding(named), []
        if _SUMMARY.search(msg):
            return _summary(result), []

    # concept / knowledge-base questions (work with or without a scan)
    kb, sources = _kb_answer(msg, 3)
    if kb:
        prefix = "" if _CONCEPT.search(msg) else "Here's what I found in the security knowledge base:\n\n"
        return prefix + kb, sources

    # nothing matched
    if result:
        return _summary(result), []
    return ("I couldn't find that in my knowledge base. I can explain any finding, tell you which are false "
            "positives, what to fix first, or your compliance posture — run or open a scan and ask away.\n\n"
            "*(Tip: set `LLM_PROVIDER` in `.env` — e.g. `ollama`, `anthropic`, or an OpenAI-compatible API — "
            "to unlock free-form answers.)*"), []
