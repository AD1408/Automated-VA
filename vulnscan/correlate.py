"""Merge, enrich, prioritise and triage findings from all tools."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .config import Settings
from .llm import LLM, LLMError
from .models import Confidence, Finding, Severity
from .owasp import map_finding
from .rag import get_kb, guidance_text

CONF_RANK = {"high": 2, "medium": 1, "low": 0}


def _loc_label(f: Finding) -> str:
    """Short label for where a finding was found, used when listing merged sub-evidence."""
    loc = f.location
    if loc.url:
        path = urlsplit(loc.url).path
        return path or loc.url
    return loc.file or loc.host or ""


def _finalise_directory_listings(findings: list[Finding]) -> None:
    """Give the collapsed directory-listing finding a neutral title and a location that reflects ALL the
    affected directories, instead of inheriting one tool's template title and a single path."""
    for f in findings:
        if "CWE-548" not in (f.cwe or []):
            continue
        paths = _re.findall(r"• directory listing at (\S+)", f.evidence or "")
        seen: list[str] = []
        for p in paths:
            if p not in seen:
                seen.append(p)
        if len(seen) <= 1:
            continue  # a single-location listing keeps its specific title/location
        f.title = f"Directory listing enabled ({len(seen)} locations)"
        host = _host_of(f)
        # The report's location column renders the first non-empty of file/url/host/component, so clear the
        # single-path url/file/host and put the full host+paths list in component, so ALL paths are shown.
        f.location.url = ""
        f.location.file = None
        f.location.host = ""
        f.location.component = (f"{host}: " if host else "") + ", ".join(seen)


def _note_path(cur: Finding, f: Finding) -> None:
    """Record a directory-listing path on the collapsed finding so one 'Directory listing' finding
    lists every affected directory (/config/, /docs/, /dvwa/, …) instead of splitting per path. A tool
    like nikto reports several paths in ONE finding (its main URL plus more in the evidence), so collect
    the path from the location AND every URL mentioned in the evidence."""
    from urllib.parse import urlsplit as _us
    paths = []
    if f.location.url:
        paths.append(_us(f.location.url).path)
    elif f.location.file:
        paths.append(f.location.file)
    for u in re.findall(r"https?://[^\s,)]+", f.evidence or ""):
        paths.append(_us(u).path)
    for path in paths:
        if not path:
            continue
        line = f"• directory listing at {path}"
        if line not in (cur.evidence or ""):
            cur.evidence = (cur.evidence.rstrip() + "\n" + line) if cur.evidence else line


def _merge_evidence(cur: Finding, f: Finding) -> None:
    """Preserve each merged finding's proof as a sub-item so collapsing (e.g. every file under
    /ftp into one directory finding) never discards evidence like the confidential acquisitions.md."""
    ev = (f.evidence or "").strip()
    if not ev or ev in (cur.evidence or ""):
        return
    label = _loc_label(f)
    item = f"• {label}: {ev}" if label else f"• {ev}"
    cur.evidence = (cur.evidence.rstrip() + "\n" + item) if cur.evidence else item


# Our own checks author cleaner titles and better-calibrated severities than third-party scanners,
# so when the same issue is reported by several tools, let the highest-priority tool drive the headline
# rather than letting nikto's raw string ("Suggested security header missing: referrer-policy.") and its
# default severity win just because its number is higher. Order: our own checks first (http_checks,
# webprobe), then zap/nuclei, then nikto last; anything else sits in the middle.
_HEADLINE_TOOL_RANK = {"http_checks": 4, "webprobe": 4, "zap": 3, "nuclei": 3, "nikto": 1}


def _headline_key(f: Finding) -> tuple:
    # (tool tier, severity): the higher-priority tool authors the headline, and within the same tier
    # the more severe member wins.
    return (_HEADLINE_TOOL_RANK.get(f.tool, 2), f.severity.rank)


def _fold(cur: Finding, f: Finding) -> None:
    """Fold finding f into cur: take the headline (title/severity/location) from the most authoritative
    member, union identifiers and sources, and retain every distinct finding's evidence as a sub-item."""
    _merge_evidence(cur, f)
    if _headline_key(f) > _headline_key(cur):
        # a first-party / more-severe member drives the headline (so a HIGH confidential file isn't
        # hidden behind a lower-severity directory listing, and nikto's raw title/severity never
        # overrides our own check's clean one)
        cur.severity = f.severity
        if f.title:
            cur.title = f.title
        if f.description:
            cur.description = f.description
        if f.location and (f.location.url or f.location.file or f.location.host):
            cur.location = f.location
    if CONF_RANK[f.confidence.value] > CONF_RANK[cur.confidence.value]:
        cur.confidence = f.confidence
    for attr in ("cve", "cwe", "owasp", "owasp_llm", "references", "sources"):
        vals = getattr(cur, attr)
        for v in getattr(f, attr):
            if v not in vals:
                vals.append(v)
    cur.remediation = cur.remediation or f.remediation
    cur.description = cur.description or f.description


# Canonical issue types: the SAME web finding is reported by several tools under different
# rule_ids and titles (so their fingerprints differ and the first merge pass misses them).
# We collapse these known classes by (type, location) in a second pass. Only well-understood
# hygiene findings are listed, so distinct issues that merely share a CWE are never merged.
_CANON_TYPES: list[tuple] = [
    # null-byte bypass is a DISTINCT exploit, matched before the /ftp path rule so the two
    # null-byte files collapse together (one HIGH finding) instead of into the /ftp directory listing.
    (re.compile(r"null.?byte|improper.null|null-byte-filter", re.I), "null-byte-bypass"),
    (re.compile(r"content.security.policy|\bcsp\b", re.I), "missing-csp"),
    (re.compile(r"cross.?domain.*(javascript|script|\bjs\b)\s*(inclusion|source)|cross-domain js", re.I), "cross-domain-js"),
    # CORS: include ZAP's own alert name ("Cross-Domain Misconfiguration") and nikto's free-text form.
    (re.compile(r"cross.origin resource sharing|access.control.allow.origin|\bcors\b|cross.?domain\s+misconfig|arbitrary\s+origin", re.I), "cors-misconfig"),
    (re.compile(r"anti.?clickjack|x.frame.options|frame.?ancestors|clickjack", re.I), "clickjacking"),
    (re.compile(r"strict.transport.security|\bhsts\b", re.I), "missing-hsts"),
    (re.compile(r"x.content.type.options|mime.?sniff", re.I), "missing-content-type-options"),
    (re.compile(r"referrer.policy", re.I), "referrer-policy"),
    (re.compile(r"cookie.*(httponly|secure|samesite)|\bhttponly\b|\bsamesite\b", re.I), "cookie-flags"),
    (re.compile(r"cache.?control|retrieved from cache|\bstorable\b", re.I), "cache-control"),
    (re.compile(r"(^|[^a-z])/ftp\b|ftp (folder|directory|server)", re.I), "ftp-directory"),
    (re.compile(r"\bswagger\b|api.?docs|openapi", re.I), "api-docs"),
    (re.compile(r"prometheus|/metrics\b|metrics endpoint", re.I), "metrics-endpoint"),
    (re.compile(r"server.?status", re.I), "server-status"),
    # directory listing / browsing / indexing — ZAP ("Directory Browsing"), nikto ("Directory indexing
    # found"), nuclei ("directory-listing") all name it differently. Per-PATH, so /config/ and /docs/
    # stay separate but the three tools' reports of the SAME directory collapse into one.
    (re.compile(r"directory (listing|browsing|indexing)|\bindex of\b|directory-listing|autoindex", re.I), "directory-listing"),
    # version / software disclosure via banners or headers (Server:, X-Powered-By, ZAP's "Server Leaks
    # Version Information", nikto's version notes). "version-based" (the CVE rollup) is excluded below.
    (re.compile(r"version (disclosure|information)|leaks?\s+(its\s+|the\s+)?version|software version|x.powered.by|server\s+banner", re.I), "version-disclosure"),
]
# Pure hygiene / exposure classes where different tools legitimately tag different CWEs for the SAME
# issue (a missing-SameSite cookie is CWE-614 to one tool and CWE-1275 to another). Within these
# classes we collapse by (type, location) WITHOUT requiring CWE overlap, so cross-tool duplicates fold.
# NOTE: only classes where tools describe the SAME issue but tag different CWEs. Location-based
# exposures (api-docs, ftp-directory, metrics, server-status) are deliberately NOT here: a distinct
# issue (e.g. an outdated component) can co-locate with the exposure and must stay a separate finding.
_HYGIENE_TYPES = {"missing-csp", "cross-domain-js", "cors-misconfig", "clickjacking", "missing-hsts",
                  "missing-content-type-options", "referrer-policy", "cookie-flags", "cache-control",
                  "directory-listing", "version-disclosure"}
# Host-level issues: collapse per host, not per URL. Response headers / cookies are reported once
# per page crawled; a browsable /ftp directory is one exposure however many files are listed in it;
# the null-byte bypass is one issue however many backup files it leaks.
_SITEWIDE = {"missing-csp", "cross-domain-js", "cors-misconfig", "clickjacking", "missing-hsts",
             "missing-content-type-options", "referrer-policy", "cookie-flags", "cache-control",
             "ftp-directory", "null-byte-bypass", "version-disclosure", "directory-listing"}


def _canonical_type(f: Finding) -> str:
    # A directory-listing / browsable-directory finding is reliably CWE-548 whatever the tool calls it
    # (nikto's "configuration information may be available" never contains the word "listing"), so match
    # on the CWE first — collapsed per path below, so /config/ and /docs/ stay distinct.
    if "CWE-548" in (f.cwe or []):
        return "directory-listing"
    # include the URL path so e.g. a nikto "Directory indexing found" at /ftp/ is recognised as the
    # ftp-directory class even though its title doesn't contain the word "ftp".
    path = urlsplit(f.location.url).path if f.location.url else ""
    blob = f"{f.title} {f.rule_id} {path}"
    for rx, name in _CANON_TYPES:
        if rx.search(blob):
            return name
    return ""


def _host_of(f: Finding) -> str:
    loc = f.location
    if loc.url:
        p = urlsplit(loc.url)
        return p.hostname or p.netloc
    return loc.host or ""


def _location_key(f: Finding, sitewide: bool) -> str:
    # Site-wide issues collapse per HOSTNAME regardless of whether the tool recorded a full URL
    # (zap) or just a host (nikto) — otherwise the same CORS/CSP/ftp issue stays split across tools.
    if sitewide:
        h = _host_of(f)
        return ("host:" + h) if h else ""
    loc = f.location
    if loc.url:
        p = urlsplit(loc.url)
        return "u:" + f"{p.scheme}://{p.netloc}{p.path}".rstrip("/")
    if loc.file:
        return "f:" + str(loc.file)
    if loc.host:
        return f"h:{loc.host}:{loc.port or ''}"
    return ""


# A private/internal-IP or generic information-disclosure finding on the SAME URL as a real exposure
# (e.g. an admin endpoint readable without auth) is just evidence of what that endpoint leaks, not a
# separate issue — fold it into the more-severe co-located finding rather than reporting it twice.
_DISCLOSURE_RX = re.compile(
    r"private\s+ip|internal\s+ip|ip\s+address\s+(found|disclos)|information\s+disclosure|rfc\s?1918", re.I)


def _is_disclosure(f: Finding) -> bool:
    return f.severity.rank <= Severity.medium.rank and bool(_DISCLOSURE_RX.search(f"{f.title} {f.rule_id}"))


def _subsume_disclosures(findings: list[Finding]) -> list[Finding]:
    by_url: dict[str, list[Finding]] = {}
    for f in findings:
        if f.location.url:
            by_url.setdefault(_location_key(f, sitewide=False), []).append(f)
    drop: set[int] = set()
    for grp in by_url.values():
        disclosures = [f for f in grp if _is_disclosure(f)]
        others = [f for f in grp if not _is_disclosure(f)]
        if not (disclosures and others):
            continue
        host = max(others, key=lambda f: f.severity.rank)
        for d in disclosures:
            detail = (d.evidence or d.title).strip()
            note = f"This endpoint also leaks an internal/private IP address: {detail}"
            host.evidence = (host.evidence.rstrip() + "\n" + note) if host.evidence else note
            host.sources = list(dict.fromkeys((host.sources or [host.tool]) + (d.sources or [d.tool])))
            drop.add(id(d))
    return [f for f in findings if id(f) not in drop]


_OUTDATED_RX = re.compile(r"appears?\s+to\s+be\s+outdated|out[\s-]?of[\s-]?date|\boutdated\b|end.of.life|"
                          r"no longer supported|\beol\b", re.I)
_SERVER_RX = re.compile(r"apache|nginx|openssl|\bphp\b|\biis\b|httpd|\bserver\b", re.I)


def _merge_version_rollups(findings: list[Finding]) -> list[Finding]:
    """nmap and OpenVAS each produce an unconfirmed 'outdated-service…' version rollup for the same host.
    Collapse them into ONE per host (prefer nmap's as the headline), accumulating every NVT line, CVE and
    source — so the report has a single 'Outdated Apache 2.4.25' rollup instead of two thin copies."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        if f.unconfirmed and (f.rule_id or "").startswith("outdated-service"):
            groups.setdefault(_host_of(f), []).append(f)
    drop: set[int] = set()
    for host, rolls in groups.items():
        if len(rolls) < 2:
            continue
        rolls.sort(key=lambda f: 0 if "openvas" not in (f.rule_id or "") else 1)  # nmap first = headline
        head = rolls[0]
        for f in rolls[1:]:
            _merge_evidence(head, f)
            head.cve = list(dict.fromkeys((head.cve or []) + (f.cve or [])))[:80]
            for c, s in (f.cve_cvss or {}).items():
                head.cve_cvss.setdefault(c, s)
            head.sources = list(dict.fromkeys((head.sources or [head.tool]) + (f.sources or [f.tool])))
            if (f.cvss or 0) > (head.cvss or 0):
                head.cvss = f.cvss
            drop.add(id(f))
    return [f for f in findings if id(f) not in drop]


def _fold_outdated_server(findings: list[Finding]) -> list[Finding]:
    """A tool's free-text '<server> appears to be outdated' note (nikto) is the SAME issue as the nmap
    version-CVE rollup for that host — fold it in so it isn't a second, thinner copy. A JS/dependency
    'outdated component' (CWE-1104) is a different issue and is left alone."""
    rollups: dict[str, Finding] = {}
    for f in findings:
        if f.unconfirmed and (f.rule_id or "").startswith("outdated-service"):
            rollups.setdefault(_host_of(f), f)
    if not rollups:
        return findings
    drop: set[int] = set()
    for f in findings:
        if f.unconfirmed or "CWE-1104" in (f.cwe or []):
            continue
        if _OUTDATED_RX.search(f.title) and _SERVER_RX.search(f.title):
            r = rollups.get(_host_of(f))
            if r is not None and id(r) != id(f):
                _merge_evidence(r, f)
                r.sources = list(dict.fromkeys((r.sources or [r.tool]) + (f.sources or [f.tool])))
                drop.add(id(f))
    return [f for f in findings if id(f) not in drop]


def _cwe_compatible(a: Finding, b: Finding) -> bool:
    """True when two findings can be the same issue by CWE: one carries no CWE, or they share one.
    Two findings with non-empty, disjoint CWE sets (e.g. CWE-200 vs CWE-1104) are different issues."""
    ca, cb = set(a.cwe or []), set(b.cwe or [])
    return not ca or not cb or bool(ca & cb)


def merge(findings: list[Finding]) -> list[Finding]:
    """De-duplicate findings. Pass 1: fold exact fingerprint matches (same tool/rule/location,
    and identical CVEs across tools). Pass 2: collapse the same well-known web issue reported by
    different tools under different rule_ids/titles (CSP, CORS, cross-domain JS, /ftp, ...)."""
    by_fp: dict[str, Finding] = {}
    for f in findings:
        f = map_finding(f.clip())
        if not f.sources:
            f.sources = [f.tool]
        fp = f.fingerprint
        if fp not in by_fp:
            by_fp[fp] = f
        else:
            _fold(by_fp[fp], f)
    # ---- pass 2: collapse the same issue class reported by multiple tools ----
    kept: dict[tuple, Finding] = {}
    merged: list[Finding] = []
    for f in by_fp.values():
        ct = _canonical_type(f)
        lk = _location_key(f, sitewide=ct in _SITEWIDE) if ct else ""
        # Never canonical-collapse a finding already flagged as a false positive (e.g. a tool-self
        # "ZAP is out of date" alert that happens to sit on /api-docs) into a real target finding, and
        # never collapse an unconfirmed version-CVE rollup into anything.
        if ct and lk and f.status != "likely_false_positive" and not f.unconfirmed:
            key = (ct, lk)
            existing = kept.get(key)
            # Two findings that merely share a URL but describe different weaknesses (disjoint CWEs)
            # are different issues and must stay separate — EXCEPT within the hygiene/exposure classes,
            # where tools legitimately disagree on the CWE for the very same issue.
            if existing is not None and (ct in _HYGIENE_TYPES or _cwe_compatible(existing, f)):
                _fold(existing, f)
                if ct == "directory-listing":
                    _note_path(existing, f)  # keep every affected directory path visible in the evidence
                continue
            if existing is None:
                kept[key] = f
                if ct == "directory-listing":
                    _note_path(f, f)
        merged.append(f)
    # Fold co-located private-IP / info-disclosure findings into the real exposure at that URL
    merged = _subsume_disclosures(merged)
    # Collapse nmap's and OpenVAS's per-host version rollups into one before folding nikto's note in
    merged = _merge_version_rollups(merged)
    # Fold "<server> appears to be outdated" notes into the nmap version-CVE rollup for that host
    merged = _fold_outdated_server(merged)
    _finalise_directory_listings(merged)
    # Cross-tool confirmation raises confidence — but NOT for unconfirmed, version-based findings: two
    # tools reading the same version banner corroborate nothing, so a rollup must stay low-confidence
    # until an actual check (OpenVAS, a nuclei CVE template) confirms it.
    for f in merged:
        if not f.unconfirmed and len(set(f.sources)) > 1 and f.confidence != Confidence.high:
            f.confidence = Confidence.high
    return merged


# ------------------------------------------------------------------ enrichment
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


def _kev_set(settings: Settings) -> set[str]:
    cache = settings.data_dir / "cache" / "kev.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    if not cache.exists() or time.time() - cache.stat().st_mtime > 86400:
        try:
            r = httpx.get(KEV_URL, timeout=30)
            r.raise_for_status()
            cache.write_text(r.text)
        except httpx.HTTPError:
            if not cache.exists():
                return set()
    try:
        return {v["cveID"] for v in json.loads(cache.read_text()).get("vulnerabilities", [])}
    except (ValueError, KeyError):
        return set()


def enrich(findings: list[Finding], settings: Settings, log=print) -> None:
    cves = sorted({c for f in findings for c in f.cve})
    if not cves or not settings.enrich_online:
        return
    kev = _kev_set(settings)
    epss: dict[str, float] = {}
    for i in range(0, len(cves), 100):
        try:
            r = httpx.get(EPSS_URL, params={"cve": ",".join(cves[i:i + 100])}, timeout=30)
            r.raise_for_status()
            for row in r.json().get("data", []):
                epss[row["cve"]] = float(row["epss"])
        except (httpx.HTTPError, ValueError, KeyError) as e:
            log(f"enrichment: EPSS lookup failed ({e.__class__.__name__})")
            break
    for f in findings:
        if any(c in kev for c in f.cve):
            f.kev = True
            # an unconfirmed, version-based rollup must NOT be promoted to HIGH just because one of its
            # many CVEs is on KEV — it is still unconfirmed and stays out of the counts.
            if f.severity.rank < Severity.high.rank and not f.unconfirmed:
                f.severity = Severity.high
        scores = [epss[c] for c in f.cve if c in epss]
        if scores:
            # EPSS is a probability in [0,1); never let it read as a certainty (1.0 -> "100%")
            f.epss = min(max(scores), 0.999)
        # The version-CVE rollup: rank its CVEs by real-world risk (CISA KEV first, then EPSS, then
        # CVSS) rather than CVSS alone, rebuild the shown "top CVEs", and make the references list
        # match exactly those CVEs — so fresh high-CVSS CVEs don't bury known-exploited ones, and the
        # references never cite CVEs absent from the top list.
        if f.unconfirmed and f.cve_cvss:
            ranked = sorted(f.cve_cvss, key=lambda c: (c in kev, epss.get(c, 0.0), f.cve_cvss.get(c, 0.0)),
                            reverse=True)
            topn = ranked[:15]

            def _lbl(c: str) -> str:
                bits = [c]
                if c in kev:
                    bits.append("KEV")
                if c in epss:
                    bits.append(f"EPSS {min(epss[c], 0.999) * 100:.1f}%")
                bits.append(f"CVSS {f.cve_cvss.get(c, 0)}")
                return f"{bits[0]} ({', '.join(bits[1:])})"
            f.evidence = ("Top CVEs (CISA KEV first, then EPSS, then CVSS): "
                          + "; ".join(_lbl(c) for c in topn)
                          + (f" … and {len(ranked) - len(topn)} more" if len(ranked) > len(topn) else ""))
            f.cve = ranked[:60]
            f.references = [f"https://nvd.nist.gov/vuln/detail/{c}" for c in topn]
            continue  # skip the per-CVE reference expansion below (it would cite every CVE)
        # authoritative CVE references (cve.org + NVD) for every CVE on the finding
        for c in f.cve:
            for url in (f"https://www.cve.org/CVERecord?id={c}", f"https://nvd.nist.gov/vuln/detail/{c}"):
                if url not in f.references:
                    f.references.insert(0, url)


# ------------------------------------------------------------------ accuracy / confidence model
# How trustworthy each tool's raw finding is, before other signals. CVE/version-based tools are
# near-deterministic; pattern and LLM-based tools are softer and need corroboration.
BASE_TOOL_CONF = {
    "grype": 82, "trivy": 80, "openvas": 80, "nmap": 55, "sqlmap": 92, "testssl": 85,
    "gitleaks": 70, "semgrep": 68, "bandit": 62, "nikto": 45, "nuclei": 78, "zap": 60,
    "http_checks": 88, "modelscan": 85, "prowler": 85, "prompt_guard": 60, "webprobe": 92,
    "llm_redteam": 72, "garak": 70, "llm_design_review": 35,
}


def score_accuracy(findings: list[Finding]) -> None:
    """Assign every finding a 0-100 confidence_score, a verdict tier and the human-readable signals
    behind it. This is how the tool estimates its own accuracy instead of trusting any single model."""
    for f in findings:
        signals: list[str] = []
        base = max(BASE_TOOL_CONF.get(s, 55) for s in (f.sources or [f.tool]))
        score = float(base)
        signals.append(f"base reliability of {'/'.join(f.sources or [f.tool])}: {base}%")

        # deterministic facts raise confidence a lot
        if f.cve and (f.cvss or f.epss is not None):
            score += 8; signals.append("backed by a published CVE with scoring data")
        if f.kev:
            score += 10; signals.append("on CISA KEV (known exploited in the wild)")
        if f.fixed_version:
            score += 4; signals.append("vendor confirms an affected/fixed version")

        # corroboration across independent tools
        n = len(set(f.sources))
        if n > 1:
            score += min(14, 7 * (n - 1)); signals.append(f"independently reported by {n} tools")

        # the tool's own confidence rating for this finding
        score += {"high": 6, "medium": 0, "low": -10}[f.confidence.value]
        if f.confidence.value != "medium":
            signals.append(f"tool-reported confidence: {f.confidence.value}")

        # evidence present
        if f.evidence.strip():
            score += 3; signals.append("concrete evidence captured")
        else:
            score -= 4

        # LLM triage outcome (if it ran)
        if f.triage_note:
            if f.status == "likely_false_positive":
                score -= 45; signals.append("AI triage flagged this as a likely false positive")
            else:
                score += 6; signals.append("AI triage reviewed it and did not dispute it")

        # design-review items are LLM-authored hypotheses -> keep them humble
        if f.tool == "llm_design_review":
            score -= 8; signals.append("generated by an AI design review — treat as a lead, verify manually")

        score = max(1, min(100, round(score)))

        # blend in the learned model (if trained): calibrates the score and improves with feedback
        try:
            from .ml import predict_true_positive
            p = predict_true_positive({
                "severity": f.severity.value, "confidence": f.confidence.value, "tool": f.tool,
                "category": f.category, "sources": f.sources or [f.tool], "cve": f.cve, "cvss": f.cvss,
                "epss": f.epss, "kev": f.kev, "evidence": f.evidence, "title": f.title,
                "location": {"file": f.location.file}})
            if p is not None:
                score = max(1, min(100, round(0.6 * score + 0.4 * 100 * p)))
                signals.append(f"learned model: {round(100 * p)}% likely a true positive")
        except Exception:
            pass

        # Design-review items are architectural hypotheses (missing auth, no rate limiting, weak
        # access control, …). They are inherently unproven, but they are NOT false positives — a
        # human should review them. So the scoring model may never auto-dismiss them; the worst it
        # can do is 'needs review'. Only explicit AI/heuristic triage or a reviewer can mark them FP.
        is_advisory = f.tool == "llm_design_review" or f.category == "design"

        # user feedback is authoritative
        if f.user_verdict == "confirmed":
            score, verdict = 100, "verified"; signals.insert(0, "confirmed by a reviewer")
        elif f.user_verdict == "dismissed":
            score, verdict = 0, "false_positive"; signals.insert(0, "dismissed by a reviewer")
        elif f.status == "likely_false_positive":
            verdict = "false_positive"  # AI/heuristic triage already judged it a likely FP
        elif score >= 80:
            verdict = "verified"
        elif score >= 58:
            verdict = "likely"
        elif score >= 20:
            verdict = "uncertain"  # low confidence, but still a lead worth a human look
        elif is_advisory:
            # keep it out of the false-positive bucket: it's an advisory lead, not noise
            verdict = "uncertain"
            score = max(score, 30)
            signals.append("advisory design-review item — flagged for human review, not auto-dismissed")
        else:
            verdict = "false_positive"

        f.confidence_score = score
        f.verdict = verdict
        f.accuracy_signals = signals[:6]
        f.status = "open" if verdict != "false_positive" else "likely_false_positive"


def apply_user_verdict(f: Finding, verdict: str) -> None:
    f.user_verdict = verdict if verdict in ("confirmed", "dismissed") else ""
    score_accuracy([f])


def accuracy_summary(findings: list[Finding]) -> dict:
    tiers = {"verified": 0, "likely": 0, "uncertain": 0, "false_positive": 0}
    for f in findings:
        tiers[f.verdict] = tiers.get(f.verdict, 0) + 1
    open_f = [f for f in findings if f.status == "open"]
    # scan-level confidence comes from the ensemble model (risk-weighted over open findings),
    # not a flat mean. `mean_confidence` is still returned (legacy flat average) for compatibility.
    try:
        from .ml.confidence import scan_confidence
        conf = scan_confidence(findings)
    except Exception:
        scored = [f.confidence_score for f in findings]
        m = round(sum(scored) / len(scored)) if scored else 0
        conf = {"scan_confidence": m, "mean_confidence": m, "band": "", "model": "heuristic",
                "method": "", "agreement_pct": 0, "dispersion": 0, "components": {"n_open": len(open_f)}}
    return {
        "tiers": tiers,
        "confidence": conf,                        # full model output
        "scan_confidence": conf["scan_confidence"],  # headline (replaces the flat mean)
        "mean_confidence": conf["mean_confidence"],  # legacy flat mean, kept for back-compat
        "high_confidence_pct": round(100 * sum(1 for f in open_f if f.confidence_score >= 80) / len(open_f)) if open_f else 0,
        "flagged_false_positives": tiers["false_positive"],
        "reviewed": sum(1 for f in findings if f.user_verdict),
    }


def risk_score(f: Finding) -> float:
    s = f.severity.rank * 22 + (f.confidence_score / 100) * 18 + (f.epss or 0) * 20 + (15 if f.kev else 0)
    if f.status == "likely_false_positive":
        s -= 60
    if f.unconfirmed:  # keep unconfirmed, version-based matches below confirmed findings in the list
        s -= 40
    return round(s, 1)


def prioritise(findings: list[Finding]) -> list[Finding]:
    """Sort strictly by severity first (all criticals, then highs, …), then confirmed before unconfirmed
    within a severity, then by the finer risk score. Likely-false-positives sink to the bottom. This keeps
    a high from ever sitting among the criticals, and keeps the unconfirmed version rollup out of the
    middle of the confirmed findings of the same severity."""
    def key(f: Finding):
        not_fp = 0 if f.status == "likely_false_positive" else 1
        confirmed = 0 if f.unconfirmed else 1
        return (not_fp, f.severity.rank, confirmed, risk_score(f))
    return sorted(findings, key=key, reverse=True)


import re as _re

# --- deterministic triage (runs with no LLM) to cut common false positives -------------
_TEST_PATH = _re.compile(r"(^|/)(tests?|spec|specs|__tests__|examples?|samples?|mocks?|fixtures?|docs?|e2e|benchmark)s?/", _re.I)
_PLACEHOLDER = _re.compile(
    r"(example|sample|dummy|placeholder|changeme|change-me|your[_-]?(key|token|secret|password)|"
    r"xxxx+|\byour\b|<[^>]+>|\.\.\.|redacted|test[_-]?key|foo|bar|replace[_-]?me|insert[_-]?here|"
    r"\bnull\b|\bnone\b|\btodo\b|aaaa+|0000+|1234+|abcd|secret_key_here)", _re.I)
# generated / vendored / minified code: not hand-maintained, so SAST hits there aren't actionable
_GENERATED_PATH = _re.compile(
    r"(^|/)(vendor|vendored|third[_-]?party|node_modules|bower_components|dist|build|out|"
    r"generated|gen|\.next|\.nuxt|\.svelte-kit|migrations?)/"
    r"|\.(min|bundle|chunk)\.(js|css|mjs)$|\.generated\.|_pb2\.py$|\.pb\.go$|\.g\.dart$|\.designer\.cs$", _re.I)
# docs / sample / lockfiles: a "secret" here is an example value or an integrity hash, not a live credential
_DOC_OR_SAMPLE = _re.compile(
    r"(^|/)(changelog|readme|license|notice|authors|contributing)"
    r"|\.(md|markdown|rst|adoc|txt)$"
    r"|\.(example|sample|dist|template|tpl|tmpl)$"
    r"|\.env\.(example|sample|template|dist|local)$"
    r"|(^|/)[^/]*\.lock$|package-lock\.json$|yarn\.lock$|poetry\.lock$|pipfile\.lock$|composer\.lock$", _re.I)
# a value that really does look like a live, high-entropy credential — never auto-suppress these
_REAL_SECRET = _re.compile(r"(sk-[A-Za-z0-9]{20}|ghp_[A-Za-z0-9]{20}|gh[oprsu]_[A-Za-z0-9]{20}|hf_[A-Za-z0-9]{20}"
                           r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10}|AIza[A-Za-z0-9_\-]{20}|-----BEGIN)", _re.I)
# findings about the scanner's OWN tooling (e.g. "ZAP is out of date") describe the scanner, not
# the scanned target, and must never be reported as the target's vulnerabilities
_TOOL_SELF = _re.compile(
    r"\b(owasp\s+zap|zap|nuclei|nikto|sqlmap|openvas|semgrep|bandit|grype|trivy|syft|gitleaks)\b"
    r"[^.\n]{0,40}\b(out[\s-]?of[\s-]?date|outdated|needs?\s+updat|update\s+available|newer?\s+version|is\s+old)\b",
    _re.I)


def _is_tool_self(f: Finding) -> bool:
    return bool(_TOOL_SELF.search(f.title + " " + (f.description or "")))


def _verified_by_tool(f: Finding) -> bool:
    """True when the tool only emits this finding after actively confirming it — a nuclei template
    matcher/extractor firing, a sqlmap-confirmed injection, a successful default-login or auth bypass.
    The LLM may lower such a finding's severity but must never mark it a false positive."""
    if f.verified_by_tool:
        return True
    if f.tool in ("sqlmap", "nuclei"):  # both report ONLY on a confirmed match / successful exploit
        return True
    rid = (f.rule_id or "").lower()
    return any(k in rid for k in ("default-login", "auth-bypass", "sqli-", "reflected-xss"))


# Fixed-rule matchers for well-understood web findings, decided in code (deterministically) so their
# verdict never changes run to run and they are never sent to the LLM.
_CORS_RX = _re.compile(
    r"\bcors\b|cross.origin resource sharing|access.control.allow.origin|arbitrary\s+origin|"
    r"cross.?domain\s+misconfig", _re.I)
_INFO_HEADER_RX = _re.compile(r"\bx-recruiting\b|x-powered-by|\bvia\b header|x-aspnet|x-generator", _re.I)


def prefilter_tool_self(findings: list[Finding], log=print) -> int:
    """Mark findings about the scanner's OWN tooling ("ZAP is out of date") as false positives
    BEFORE merge, so they land in the FP appendix on their own and can never be folded into a real
    target finding that happens to share a URL (e.g. ZAP's out-of-date alert attached to /api-docs
    being joined to the Swagger-exposure finding)."""
    n = 0
    for f in findings:
        if not f.user_verdict and f.status != "likely_false_positive" and _is_tool_self(f):
            f.status = "likely_false_positive"
            f.triage_note = f.triage_note or "Describes the scanner's own tooling, not the scanned target."
            n += 1
    if n:
        log(f"flagged {n} scanner-self finding(s) before merge")
    return n


def heuristic_triage(findings: list[Finding], log=print) -> int:
    """Flag obvious false positives without needing a model: placeholder/example secrets and
    pattern findings that live in test/example/mock code. Keeps the real signal, cuts the noise."""
    flagged = 0
    for f in findings:
        if f.user_verdict:  # never override a human decision
            continue
        if f.status == "likely_false_positive":  # already handled (e.g. tool-self prefilter before merge)
            continue
        # findings about the scanner's own tooling ("ZAP is out of date") are not the target's bugs
        if _is_tool_self(f):
            f.status = "likely_false_positive"
            f.triage_note = f.triage_note or "Describes the scanner's own tooling, not the scanned target."
            flagged += 1
            continue
        # A tool-verified default login / auth bypass means the scanner actually authenticated — that is
        # full account access, HIGH at minimum. Floor the severity (mapping/description/remediation are
        # already set correctly at the scanner, so guidance is attached by the right CWE before triage).
        rid = (f.rule_id or "").lower()
        if _verified_by_tool(f) and _re.search(r"default.?login|default.?credential|auth.?bypass", rid + " " + f.title.lower()):
            if f.severity.rank < Severity.critical.rank:
                f.severity = Severity.high
            f.triage_outcome = f.triage_outcome or "confirmed"
            continue
        # A discovered admin/login page is informational, not a vulnerability and not a false positive —
        # decide it deterministically so the LLM can't dismiss "Admin login page/section found" (nikto's
        # wording, slashes and all) as "no login page". Match login+page-ish words anywhere in the title;
        # apply regardless of the tool's own severity (nikto rates it medium, which previously skipped
        # this rule and let the LLM mark it a false positive), but never touch an actual exploit finding.
        tl = f.title.lower()
        is_login_page = (_re.search(r"\blogin\b.*\b(page|panel|section|portal|interface|form)\b", tl)
                         or _re.search(r"\badmin\b.*\b(login|panel|interface|console|portal|section)\b", tl))
        is_exploit = _re.search(r"bypass|injection|sqli|xss|brute|csrf|traversal|default.?(login|cred)|takeover", tl)
        if is_login_page and not is_exploit and f.severity.rank <= Severity.medium.rank:
            f.severity = Severity.info
            f.triage_outcome = "confirmed"
            f.triage_note = f.triage_note or "A login/admin page exists at this URL — informational, not a vulnerability."
            continue
        # clickjacking / X-Frame-Options on non-page endpoints (websocket/polling, API, JSON) is a
        # false positive — those responses are never rendered in a frame
        url_l = (f.location.url or "").lower()
        if _re.search(r"clickjack|x.frame.options|frame.?ancestors", (f.title + " " + (f.description or "")).lower()) \
                and _re.search(r"/socket\.io/|/sockjs|transport=polling|/api/|\.json(\?|$)", url_l):
            f.status = "likely_false_positive"
            why = ("This endpoint is a WebSocket/polling or JSON API response, not an HTML page, so it is "
                   "never rendered inside a frame — clickjacking does not apply and X-Frame-Options would "
                   "have no effect here.")
            f.triage_note = why
            f.description = why  # overwrite the generic "page can be framed" text so the FP note never contradicts itself
            flagged += 1
            continue
        # HSTS only has meaning over HTTPS; flagging "missing HSTS" on a plain-HTTP URL is moot — the
        # real problem is the lack of HTTPS, reported separately as cleartext transport (CWE-319).
        if _re.search(r"\bhsts\b|strict.transport.security", (f.title + " " + (f.description or "")).lower()) \
                and url_l.startswith("http://"):
            f.status = "likely_false_positive"
            f.triage_note = ("HSTS applies only to HTTPS responses; this site is served over cleartext HTTP, "
                             "so the real issue is the absence of HTTPS (see the cleartext-transport finding), "
                             "not a missing HSTS header.")
            flagged += 1
            continue
        blob = f"{f.title} {f.description or ''} {f.evidence or ''}"
        # Session ID in a socket.io / engine.io transport URL: the 'sid' there is a transport handshake
        # id, not a user's login session, so exposing it in the URL is not a session-management flaw.
        if _re.search(r"session\s*id.*url|url.*session\s*id|session id in url", blob, _re.I) \
                and _re.search(r"/socket\.io/|/sockjs|[?&](sid|eio|transport)=", url_l):
            f.status = "likely_false_positive"
            f.triage_outcome = "false_positive"
            f.triage_note = ("The 'sid' in this URL is a socket.io/engine.io transport handshake id, not a "
                             "user login session, so exposing it in the URL is not a session-management risk.")
            flagged += 1
            continue
        # CORS that reflects arbitrary origins WITHOUT allowing credentials is a real misconfiguration
        # but low impact on its own (the browser attaches no cookies/credentials to the cross-origin
        # read). Decide it in code so the verdict never flip-flops: a true finding, capped at LOW.
        if _CORS_RX.search(blob) and not _re.search(
                r"allow-credentials:\s*true|credentials\s+are\s+allowed|with\s+credentials", blob, _re.I):
            if f.severity.rank > Severity.low.rank:
                f.severity = Severity.low
                f.triage_outcome = "downgraded"
            else:
                f.triage_outcome = "confirmed"
            f.triage_note = ("Arbitrary origins are reflected, but credentials are not allowed, so the browser "
                             "will not attach cookies or credentials to the cross-origin read and only data "
                             "already available without authentication is exposed. A real misconfiguration worth "
                             "fixing, but low impact on its own.")
            continue
        # Purely informational response headers (e.g. X-Recruiting) disclose a minor implementation
        # detail and carry no direct security impact — a true finding, but INFO, not LOW.
        if _INFO_HEADER_RX.search(blob) and f.severity.rank <= Severity.low.rank:
            f.severity = Severity.info
            f.triage_outcome = "confirmed"
            f.triage_note = f.triage_note or ("Informational header disclosing a minor implementation detail; "
                                              "no direct security impact.")
            continue
        file = f.location.file or ""
        # placeholder / example secrets are the #1 false positive
        if f.category == "secret":
            blob = (f.evidence + " " + f.title + " " + file).lower()
            if _PLACEHOLDER.search(blob) and not _re.search(r"(sk-|ghp_|hf_|akia|xox|-----begin)", blob):
                f.status = "likely_false_positive"
                f.triage_note = f.triage_note or "Looks like a placeholder/example value, not a live secret."
                flagged += 1
                continue
        # anything living in test / fixture / example / sample / mock / docs paths is not on the
        # deployed path: bundled fixtures are *intentionally* vulnerable (old deps, planted secrets,
        # insecure patterns) so they must not inflate a scan of a repo that merely ships such fixtures.
        if file and _TEST_PATH.search("/" + file):
            # dependency / IaC / config findings here are scaffolding, whatever their CVE severity
            if f.category in ("dependency", "iac", "cloud", "tls"):
                f.status = "likely_false_positive"
                f.triage_note = f.triage_note or "Located in test/fixture/example assets, not the deployed path."
                flagged += 1
                continue
            # SAST / secret pattern findings in test code are usually not production-exploitable
            if f.tool in ("semgrep", "bandit", "gitleaks") and f.severity.rank <= Severity.high.rank:
                f.status = "likely_false_positive"
                f.triage_note = f.triage_note or "Located in test/example/mock code, not the production path."
                flagged += 1
                continue
        # generated / vendored / minified code is not hand-edited: SAST hits there aren't actionable
        if file and _GENERATED_PATH.search("/" + file) and f.tool in ("semgrep", "bandit", "gitleaks", "nuclei"):
            f.status = "likely_false_positive"
            f.triage_note = f.triage_note or "In generated/vendored/minified code that isn't hand-maintained."
            flagged += 1
            continue
        # a "secret" in docs / sample files / lockfiles is an example value or an integrity hash,
        # unless the value itself looks like a real high-entropy credential
        if f.category == "secret" and file and _DOC_OR_SAMPLE.search("/" + file):
            if not _REAL_SECRET.search(f.evidence + " " + f.title):
                f.status = "likely_false_positive"
                f.triage_note = f.triage_note or "In documentation/sample/lockfile — an example value, not a live credential."
                flagged += 1
                continue
    # every finding the deterministic rules sent to the FP appendix is a false-positive outcome
    for f in findings:
        if f.status == "likely_false_positive" and not f.triage_outcome:
            f.triage_outcome = "false_positive"
    if flagged:
        log(f"heuristic triage flagged {flagged} likely false positive(s) (placeholders / test code)")
    return flagged


def attach_guidance(findings: list[Finding]) -> None:
    get_kb()
    for f in findings:
        if f.severity.rank >= Severity.low.rank or f.category == "ai":
            f.guidance = guidance_text(f)


def attach_snippets(findings: list[Finding], source_dir, context: int = 3) -> int:
    """Capture the exact source lines around each file-based finding so the UI can show
    precisely where the vulnerability is, with the offending line highlighted. Secret values
    in the captured lines are scrubbed later by scrub_findings. Returns how many were attached."""
    if not source_dir:
        return 0
    from pathlib import Path
    root = Path(source_dir)
    cache: dict = {}
    n = 0
    for f in findings:
        if f.snippet or not f.location.file or not f.location.line:
            continue
        p = root / f.location.file
        if not p.is_file():
            alt = root / Path(f.location.file).name
            p = alt if alt.is_file() else p
        if not p.is_file():
            continue
        try:
            lines = cache.get(p)
            if lines is None:
                lines = p.read_text(errors="ignore").splitlines()
                cache[p] = lines
        except Exception:
            continue
        ln = f.location.line
        if ln < 1 or ln > len(lines):
            continue
        start = max(1, ln - context)
        end = min(len(lines), ln + context)
        # cap very long lines so one minified line can't blow up the payload
        f.snippet = "\n".join(line[:400] for line in lines[start - 1:end])
        f.snippet_start = start
        n += 1
    return n


# ------------------------------------------------------------------ LLM triage
TRIAGE_SYSTEM = """You are an application-security triage assistant. For each finding, choose exactly one outcome
given ONLY the evidence and code context provided:
- "confirmed": the finding is real and its severity is right.
- "downgraded": the finding is real but its impact is lower than stated; say the severity it should be
  (one of critical/high/medium/low/info).
- "false_positive": the EVIDENCE ITSELF is wrong — the issue is not actually present (test/dead code,
  sanitised input, a placeholder secret, the detector misfired). A real-but-low-impact issue is NOT a
  false positive; it is "downgraded". Reserve "false_positive" for when the evidence does not hold up.

Rules for the note, which goes into a client report:
- Judge only on the evidence shown. Do NOT use outside knowledge about what the target is or who runs it, and never
  describe the target as a demo, example, training, practice or intentionally-vulnerable app — that is not for you to assume.
- State impact precisely and keep it factual and specific to this finding's evidence.
Return a JSON array with one object per finding:
{"id": str, "outcome": "confirmed"|"downgraded"|"false_positive", "severity": str (only when downgraded), "note": str (max 40 words)}."""


def _code_context(f: Finding, source_dir: Path | None, radius: int = 6) -> str:
    if not source_dir or not f.location.file or not f.location.line:
        return ""
    p = (source_dir / f.location.file)
    try:
        lines = p.read_text(errors="ignore").splitlines()
    except OSError:
        return ""
    a, b = max(0, f.location.line - radius - 1), min(len(lines), f.location.line + radius)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(a, b))


def llm_triage(findings: list[Finding], settings: Settings, source_dir: Path | None, log=print) -> None:
    llm = LLM(settings)
    if not (settings.llm_triage and llm.enabled):
        return
    # only findings the deterministic rules did NOT already decide (triage_outcome still unset) are
    # sent to the model, so well-understood classes have a fixed verdict and never flip-flop.
    candidates = [f for f in findings
                  if not f.triage_outcome and not f.user_verdict
                  and f.tool in ("semgrep", "bandit", "gitleaks", "nikto", "zap", "nuclei")
                  and f.severity.rank >= Severity.medium.rank][: settings.llm_max_findings_to_triage]
    for i in range(0, len(candidates), 5):
        batch = candidates[i:i + 5]
        payload = [{"id": f.fingerprint, "title": f.title, "tool": f.tool, "rule": f.rule_id,
                    "location": f.location.short(), "description": f.description[:500], "evidence": f.evidence[:500],
                    "code": _code_context(f, source_dir)} for f in batch]
        try:
            # temperature 0: the same evidence must always produce the same verdict
            verdicts = llm.complete_json(TRIAGE_SYSTEM, json.dumps(payload, indent=1), max_tokens=1200, temperature=0.0)
        except LLMError as e:
            log(f"triage: {e}")
            return
        by_id = {v.get("id"): v for v in verdicts if isinstance(v, dict)} if isinstance(verdicts, list) else {}
        for f in batch:
            v = by_id.get(f.fingerprint)
            if not v:
                continue
            f.triage_note = str(v.get("note", ""))[:400]
            outcome = str(v.get("outcome", "")).lower()
            if outcome == "false_positive" or v.get("likely_false_positive") is True:
                if _verified_by_tool(f):
                    # the tool confirmed this (matcher hit / successful exploit) — the LLM may not drop it
                    f.triage_outcome = "confirmed"
                    f.triage_note = (f.triage_note + " (kept: confirmed by the tool itself)").strip()
                    log(f"triage: kept tool-verified finding the model wanted to drop — {f.title[:60]}")
                else:
                    f.status = "likely_false_positive"
                    f.triage_outcome = "false_positive"
            elif outcome == "downgraded":
                if _verified_by_tool(f):
                    # the tool actively confirmed this (e.g. nuclei logged in with default creds) — the
                    # severity it reported stands; the model may not lower it either, only drop never.
                    f.triage_outcome = "confirmed"
                    f.triage_note = (f.triage_note + " (severity kept: confirmed by the tool itself)").strip()
                    log(f"triage: kept severity of tool-verified finding — {f.title[:60]}")
                    continue
                sev_str = str(v.get("severity", "")).strip().lower()
                new_sev = Severity.parse(sev_str) if sev_str in {s.value for s in Severity} else None
                if new_sev and new_sev.rank < f.severity.rank:  # only ever lower, never raise, on a note
                    f.severity = new_sev
                    f.triage_outcome = "downgraded"
                else:  # no explicit lower severity given -> keep it as a confirmed finding, unchanged
                    f.triage_outcome = "confirmed"
            else:
                f.triage_outcome = "confirmed"


def executive_summary(meta: dict, findings: list[Finding], settings: Settings) -> str:
    # Headline counts cover CONFIRMED open findings only. Unconfirmed, version-based matches (e.g. nmap's
    # banner CVEs) are excluded so they can't manufacture a wall of criticals the scan never verified.
    def _counts(fs):
        return {s.value: sum(1 for f in fs if f.severity == s and f.status == "open") for s in Severity}
    confirmed = [f for f in findings if not f.unconfirmed]
    counts = _counts(confirmed)
    overall = next((s for s in ("critical", "high", "medium", "low") if counts[s]), "none")
    top = [f for f in confirmed if f.status == "open"][:8]
    unconf_open = sum(1 for f in findings if f.unconfirmed and f.status == "open")
    unconf_note = (f" A further {unconf_open} unconfirmed, version-based match(es) are listed separately and "
                   "are not counted here until confirmed." if unconf_open else "")
    cov = (meta.get("coverage_warning") or "")
    cov_note = (" " + cov) if cov else ""
    fallback = (f"Overall risk: {overall.upper()}. The scan of {meta['target']} produced {sum(counts.values())} open findings: "
                f"{counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, {counts['low']} low. "
                + ("Priority items: " + "; ".join(f.title for f in top[:5]) + "." if top else "No significant issues were found.")
                + unconf_note + cov_note)
    llm = LLM(settings)
    if not llm.enabled:
        return fallback
    try:
        prompt = json.dumps({"target": meta["target"], "counts": counts, "overall_risk": overall,
                             "coverage_warning": cov or None, "unconfirmed_version_matches": unconf_open,
                             "top_findings": [{"title": f.title, "severity": f.severity.value, "owasp": f.owasp + f.owasp_llm}
                                              for f in top]})
        text = llm.complete("You write concise executive summaries of security assessments for engineering managers. "
                            "Two short paragraphs, plain language, no markdown headings: overall risk, then the three "
                            "most important actions. State the overall risk using exactly the provided overall_risk "
                            "level as the headline severity — never downgrade it (if overall_risk is 'critical', say "
                            "the overall risk is critical). If coverage_warning is set, open with it as a caveat. "
                            "Do not include unconfirmed_version_matches in the risk count; mention them only as "
                            "unconfirmed if relevant.", prompt, max_tokens=500)
        return text.strip() or fallback
    except LLMError:
        return fallback
