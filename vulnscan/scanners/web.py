"""Web application scanners: built-in HTTP checks, Nuclei, Nikto, OWASP ZAP, SQLMap, testssl.sh."""
from __future__ import annotations

import csv
import json
import re
import time
from urllib.parse import parse_qs, urljoin, urlparse

import httpx

from ..models import Confidence, Finding, Location, Severity
from ..runner import ToolCancelled, ToolSkipped, is_cancelled, require, run
from ..scope import ensure_in_scope
from .base import ScanContext, Scanner, _is_noise_url


def _strip_html(html: str) -> str:
    html = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    return re.sub(r"\s+", " ", re.sub(r"(?s)<[^>]+>", " ", html)).strip()


# ============================================================ built-in checks
SECURITY_HEADERS = {
    "content-security-policy": ("Missing Content-Security-Policy header", Severity.medium, ["CWE-693"],
                                "Define a restrictive Content-Security-Policy to limit script sources and mitigate XSS."),
    "x-content-type-options": ("Missing X-Content-Type-Options header", Severity.low, ["CWE-693"],
                               "Send 'X-Content-Type-Options: nosniff'."),
    "referrer-policy": ("Missing Referrer-Policy header", Severity.info, ["CWE-200"],
                        "Send 'Referrer-Policy: strict-origin-when-cross-origin' (or stricter)."),
}
SENSITIVE_PATHS = {
    "/.git/HEAD": (re.compile(r"^ref: refs/"), "Exposed .git directory", Severity.high, ["CWE-538"]),
    "/.env": (re.compile(r"(?m)^[A-Z_]{3,}=\S+"), "Exposed .env file", Severity.critical, ["CWE-538"]),
    "/server-status": (re.compile(r"Apache Server Status"), "Apache server-status exposed", Severity.medium, ["CWE-200"]),
    "/phpinfo.php": (re.compile(r"phpinfo\(\)|PHP Version"), "phpinfo() page exposed", Severity.medium, ["CWE-200"]),
    "/.DS_Store": (re.compile(r"Bud1"), "Exposed .DS_Store file", Severity.low, ["CWE-538"]),
    "/actuator/env": (re.compile(r"propertySources"), "Spring Boot actuator /env exposed", Severity.high, ["CWE-200"]),
}
STACK_TRACE = re.compile(r"(Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|Exception in thread|"
                         r"System\.\w+Exception|Fatal error</b>:|Warning</b>:.*on line|SQLSTATE\[|ORA-\d{5}|"
                         r"node_modules/|ReferenceError:|TypeError:.*\n\s+at )")

# Minimal retire.js-style check: client-side libraries with well-known vulnerable version ranges.
_JS_LIBS = [
    ("jQuery", re.compile(r"jquery[^\"'<>]{0,12}?(\d+\.\d+\.\d+)", re.I), (3, 5, 0),
     "jQuery before 3.5.0 has known cross-site scripting issues (CVE-2020-11022 / CVE-2020-11023)."),
    ("Bootstrap", re.compile(r"bootstrap[^\"'<>]{0,12}?(\d+\.\d+\.\d+)", re.I), (4, 3, 1),
     "Bootstrap before 4.3.1 is affected by XSS in data-* attributes (e.g. CVE-2019-8331)."),
    ("AngularJS", re.compile(r"angular(?:js)?(?:\.min)?\.js[^\"'<>]{0,12}?(1\.\d+\.\d+)|angular[^\"'<>]{0,8}?(1\.\d+\.\d+)", re.I),
     (1, 999, 0), "AngularJS 1.x is end-of-life and unsupported, with unpatched security issues."),
]


def _ver(t: str) -> tuple:
    try:
        return tuple(int(x) for x in t.split("."))
    except ValueError:
        return (0,)


def detect_outdated_js(html: str, loc, tool: str) -> list[Finding]:
    """Flag outdated front-end libraries referenced in the page (e.g. jQuery 2.2.4)."""
    out, seen = [], set()
    for name, rx, safe, note in _JS_LIBS:
        m = rx.search(html or "")
        if not m or name in seen:
            continue
        ver = next((g for g in m.groups() if g), None)
        if ver and _ver(ver) < safe:
            seen.add(name)
            out.append(Finding(
                title=f"Outdated JavaScript library: {name} {ver}", severity=Severity.medium,
                confidence=Confidence.medium, tool=tool, rule_id=f"outdated-js-{name.lower()}",
                category="dependency", cwe=["CWE-1104"], owasp=["A03:2025"], location=loc,
                evidence=m.group(0)[:160], description=f"The application loads {name} {ver}. {note}",
                remediation=f"Upgrade {name} to a current, supported release and re-test."))
    return out


class HttpChecksScanner(Scanner):
    name = "http_checks"
    needs = "web"
    description = "Built-in checks: security headers, cookies, CORS, HTTPS, exposed files, error leakage"

    def run(self, ctx: ScanContext) -> list[Finding]:
        ensure_in_scope(ctx.base_url, ctx.settings)
        out: list[Finding] = []
        base = ctx.base_url.rstrip("/") + "/"
        hdrs = dict(ctx.request.auth_headers)
        with httpx.Client(timeout=15, follow_redirects=True, verify=False, headers=hdrs) as c:  # nosec B501 - a scanner must reach targets regardless of TLS validity
            r = c.get(base)
            ctx.page_texts[str(r.url)] = _strip_html(r.text)[:50_000]
            h = {k.lower(): v for k, v in r.headers.items()}
            loc = Location(url=str(r.url))
            out += detect_outdated_js(r.text, loc, self.name)
            for name, (title, sev, cwe, fix) in SECURITY_HEADERS.items():
                if name not in h:
                    out.append(Finding(title=title, severity=sev, confidence=Confidence.high, tool=self.name,
                                       rule_id=f"missing-{name}", category="web", location=loc, cwe=cwe,
                                       description=f"The response does not include the {name} header.", remediation=fix))
            csp = h.get("content-security-policy", "")
            if "x-frame-options" not in h and "frame-ancestors" not in csp:
                out.append(Finding(title="Clickjacking protection missing", severity=Severity.low, tool=self.name,
                                   rule_id="missing-frame-options", category="web", location=loc, cwe=["CWE-1021"],
                                   confidence=Confidence.high,
                                   description="Neither X-Frame-Options nor CSP frame-ancestors is set, so the page can be framed.",
                                   remediation="Send 'Content-Security-Policy: frame-ancestors 'self'' or 'X-Frame-Options: DENY'."))
            if str(r.url).startswith("https") and "strict-transport-security" not in h:
                out.append(Finding(title="Missing HSTS header", severity=Severity.low, tool=self.name, rule_id="missing-hsts",
                                   category="web", location=loc, cwe=["CWE-319"], confidence=Confidence.high,
                                   description="Strict-Transport-Security is not set, allowing protocol downgrade attacks.",
                                   remediation="Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))
            for hn in ("server", "x-powered-by", "x-aspnet-version"):
                if hn in h and re.search(r"\d", h[hn]):
                    out.append(Finding(title=f"Version disclosure in {hn} header", severity=Severity.low, tool=self.name,
                                       rule_id=f"version-{hn}", category="web", location=loc, cwe=["CWE-200"],
                                       evidence=f"{hn}: {h[hn]}", confidence=Confidence.high,
                                       description="The server reveals software versions, which helps attackers pick exploits.",
                                       remediation=f"Remove or genericise the {hn} header."))
            for raw in r.headers.get_list("set-cookie"):
                name = raw.split("=", 1)[0].strip()
                low = raw.lower()
                missing = [flag for flag, ok in (("Secure", "secure" in low or not str(r.url).startswith("https")),
                                                 ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
                if missing:
                    out.append(Finding(title=f"Cookie '{name}' missing {', '.join(missing)}", severity=Severity.low,
                                       tool=self.name, rule_id=f"cookie-flags-{name}", category="web", location=loc,
                                       cwe=["CWE-1004"] if "HttpOnly" in missing else ["CWE-614"],
                                       evidence=raw[:200], confidence=Confidence.high,
                                       description="Session cookies without these flags are easier to steal or misuse.",
                                       remediation="Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies."))
            # CORS
            evil = "https://vulnscan-cors-check.example"
            try:
                rc = c.get(base, headers={"Origin": evil})
                acao = rc.headers.get("access-control-allow-origin", "")
                acac = rc.headers.get("access-control-allow-credentials", "").lower() == "true"
                if acao == evil or (acao == "null"):
                    out.append(Finding(title="CORS policy reflects arbitrary origins", tool=self.name, rule_id="cors-reflect",
                                       severity=Severity.high if acac else Severity.low, category="web", location=loc,
                                       cwe=["CWE-942"], confidence=Confidence.high,
                                       evidence=f"Access-Control-Allow-Origin: {acao}; Allow-Credentials: {acac}",
                                       description="The server reflects any Origin in Access-Control-Allow-Origin. "
                                                   + ("Credentials are also allowed, so a malicious site can read this user's "
                                                      "authenticated responses — high impact."
                                                      if acac else
                                                      "Credentials are NOT allowed, so only responses available without a session "
                                                      "are exposed; impact is limited unless a sensitive endpoint relies on this."),
                                       remediation="Use an explicit allow-list of trusted origins; never reflect the Origin header."))
            except httpx.HTTPError:
                pass
            # Transport security
            p = urlparse(str(r.url))
            if p.scheme == "https":
                try:
                    rh = c.get(f"http://{p.hostname}/", follow_redirects=False)
                    if rh.status_code < 300 or rh.status_code >= 400 or not rh.headers.get("location", "").startswith("https"):
                        out.append(Finding(title="HTTP does not redirect to HTTPS", severity=Severity.low, tool=self.name,
                                           rule_id="no-https-redirect", category="web", cwe=["CWE-319"],
                                           location=Location(url=f"http://{p.hostname}/"), confidence=Confidence.medium,
                                           description="Plain HTTP is served without redirecting to HTTPS.",
                                           remediation="Redirect all HTTP traffic to HTTPS (301) and enable HSTS."))
                except httpx.HTTPError:
                    pass
            elif p.scheme == "http":
                # the site is served over cleartext — the real issue (not a "missing HSTS" header,
                # which does nothing without HTTPS). Only report it if HTTPS is genuinely unavailable.
                https_ok = False
                try:
                    rs = c.get(f"https://{p.hostname}/", follow_redirects=False, timeout=8)
                    https_ok = rs.status_code < 500
                except httpx.HTTPError:
                    https_ok = False
                if not https_ok:
                    out.append(Finding(title="Site served over cleartext HTTP (no HTTPS)", severity=Severity.medium,
                                       tool=self.name, rule_id="cleartext-http", category="web", cwe=["CWE-319"],
                                       location=loc, confidence=Confidence.high,
                                       description="The application is served over plain HTTP with no HTTPS available, so all "
                                                   "traffic — including credentials and session tokens — travels unencrypted and "
                                                   "can be read or altered by anyone on the network path.",
                                       remediation="Serve the site over HTTPS with a valid certificate, redirect all HTTP to HTTPS (301), then enable HSTS."))
            # exposed files
            for path, (pattern, title, sev, cwe) in SENSITIVE_PATHS.items():
                try:
                    rr = c.get(urljoin(base, path.lstrip("/")), follow_redirects=False)
                except httpx.HTTPError:
                    continue
                if rr.status_code == 200 and pattern.search(rr.text[:5000]):
                    out.append(Finding(title=title, severity=sev, tool=self.name, rule_id=f"exposed{path}", category="web",
                                       location=Location(url=str(rr.url)), cwe=cwe, confidence=Confidence.high,
                                       evidence=rr.text[:200], description=f"{path} is publicly readable.",
                                       remediation="Block access to this path in the web server and remove the file from the web root."))
            # directory listing / error leakage
            if re.search(r"<title>Index of /", r.text, re.I):
                out.append(Finding(title="Directory listing enabled", severity=Severity.low, tool=self.name,
                                   rule_id="dir-listing", category="web", location=loc, cwe=["CWE-548"],
                                   confidence=Confidence.high, description="The server lists directory contents.",
                                   remediation="Disable auto-indexing."))
            try:
                re_ = c.get(urljoin(base, "vulnscan-%ff%00'\"<probe>"), follow_redirects=False)
                m = STACK_TRACE.search(re_.text[:100_000])
                if m:
                    out.append(Finding(title="Verbose error / stack trace returned to client", severity=Severity.medium,
                                       tool=self.name, rule_id="stack-trace", category="web", cwe=["CWE-209"],
                                       location=Location(url=str(re_.url)), evidence=re_.text[max(0, m.start() - 100):m.start() + 300],
                                       confidence=Confidence.medium,
                                       description="Malformed input produces an internal error message that leaks implementation details.",
                                       remediation="Return generic error pages; log details server-side only."))
            except httpx.HTTPError:
                pass
        return out


# ============================================================ Nuclei
def parse_nuclei(lines: list[str]) -> list[Finding]:
    out = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        r = json.loads(line)
        info = r.get("info", {})
        cls = info.get("classification") or {}
        cves = [c.upper() for c in (cls.get("cve-id") or []) if c]
        cwes = [c.upper() for c in (cls.get("cwe-id") or []) if c]
        refs = info.get("reference") or []
        # Build evidence that makes the match self-evident to triage: nuclei only emits a result when a
        # template matcher/extractor fires, so spell that out (otherwise triage sees an empty evidence
        # string and wrongly calls a confirmed finding — e.g. "DVWA Default Login" — a false positive).
        parts = []
        if r.get("extracted-results"):
            parts.append("extracted: " + ", ".join(r["extracted-results"])[:300])
        if r.get("matcher-name"):
            parts.append("matcher: " + str(r["matcher-name"]))
        if r.get("matched-at"):
            parts.append("matched-at: " + str(r["matched-at"]))
        evidence = "; ".join(parts) or "nuclei template matcher fired (the tool confirmed this condition)"
        # include the actual request/response (nuclei -irr) so triage can see the proof, e.g. the 302 to
        # index.php that shows a default login actually succeeded — not just the matched URL
        if r.get("request"):
            evidence += "\n\n--- request ---\n" + str(r["request"])[:700]
        if r.get("response"):
            evidence += "\n\n--- response ---\n" + str(r["response"])[:900]
        elif r.get("request"):
            # some templates match on headers/status only and don't capture a body — say so and show the
            # status line if nuclei reported one, instead of leaving an empty "--- response ---" section
            status = r.get("matched-at", "")
            evidence += ("\n\n--- response ---\n(response body not captured by this template; match was on "
                         f"status/headers at {status})")
        tid = (r.get("template-id", "") + " " + (info.get("name") or "")).lower()
        description = info.get("description", "") or ""
        remediation = info.get("remediation", "") or ""
        # Default-login / default-credentials: fix the mapping and wording AT BIRTH (before merge/guidance
        # run) so the finding is CWE-1392 from the start — its guidance then looks up CWE-1392, not the
        # CWE-798 "secret in git history" text, and OWASP derives to A07. The description/remediation are
        # made app-agnostic instead of the template's "a test application for security professionals".
        if re.search(r"default.?login|default.?credential", tid):
            cwes = ["CWE-1392"]
            description = ("The application still accepts a well-known default account: the scanner logged in "
                           "with the shipped default credentials, granting full access with no exploitation "
                           "required. (Use of default credentials — CWE-1392.)")
            remediation = ("Change or disable the default account and rotate its password. Enforce a password "
                           "change on first login, block well-known default credentials, and remove built-in/"
                           "demo accounts in production.")
        out.append(Finding(
            title=info.get("name") or r.get("template-id", ""), severity=Severity.parse(info.get("severity")),
            confidence=Confidence.high, tool="nuclei", rule_id=r.get("template-id", ""), category="web",
            description=description, remediation=remediation,
            references=refs if isinstance(refs, list) else [refs], cve=cves, cwe=cwes,
            cvss=cls.get("cvss-score"), verified_by_tool=True,
            evidence=evidence[:2000],  # keep the request/response proof (clip() trims later if needed)
            location=Location(url=r.get("matched-at") or r.get("host")),
        ))
    return out


class NucleiScanner(Scanner):
    name = "nuclei"
    needs = "web"
    description = "Template-based detection of CVEs, exposures and misconfigurations"

    def run(self, ctx):
        exe = require("nuclei")
        ensure_in_scope(ctx.base_url, ctx.settings)
        out = ctx.artifact("nuclei.jsonl")
        sev = "medium,high,critical" if ctx.profile == "quick" else "low,medium,high,critical"
        tdir = ctx.settings.data_dir / "cache" / "nuclei-templates"
        if not tdir.exists() or not any(tdir.iterdir()):
            ctx.log("nuclei: downloading templates (first run only)")
            tdir.mkdir(parents=True, exist_ok=True)
            run([exe, "-update-templates", "-ud", str(tdir), "-duc"], 900, ok_codes=None)
            if not any(tdir.iterdir()):
                raise RuntimeError("nuclei templates could not be downloaded (needs access to github.com)")
        cmd = [exe, "-u", ctx.base_url, "-t", str(tdir), "-jsonl", "-o", str(out), "-silent", "-severity", sev,
               "-irr",  # include the matched request/response so triage sees proof (e.g. a successful default login)
               "-rl", "150", "-c", "25", "-ni", "-duc", "-exclude-tags", "dos,fuzz,intrusive", "-timeout", "8"]
        # Restrict to template classes that matter for one web app, and leave out the massive `cve` and
        # `tech` groups: on a single host they rarely fire yet make the run blow past the tool timeout
        # (killed mid-run = zero results). `full` adds cve back for completeness.
        tags = "exposure,misconfig,misconfiguration,default-login,exposed-panels,config"
        if ctx.profile == "full":
            tags += ",cve,tech"
        cmd += ["-tags", tags]
        for k, v in ctx.request.auth_headers.items():
            cmd += ["-H", f"{k}: {v}"]
        proc = run(cmd, ctx.settings.tool_timeout, ok_codes=None)
        if "FTL" in (proc.stderr or "") or "Could not run nuclei" in (proc.stderr or ""):
            raise RuntimeError((proc.stderr or "").strip().splitlines()[-1][-300:])
        return parse_nuclei(out.read_text().splitlines()) if out.exists() else []


# ============================================================ Nikto
NIKTO_PATH = re.compile(r"^/[^:\s]*:\s*")


def parse_nikto(data, spa: bool = False) -> list[Finding]:
    """Group repeated messages. Large groups usually mean the app answers 200 for every path (SPA catch-all).
    When `spa` is set (the server returned 200 for a random non-existent path), nikto's "file/dir found"
    results are unreliable, so they are capped to low confidence / info and flagged for manual verification."""
    groups: dict[str, list[tuple[str, dict]]] = {}
    hosts = data if isinstance(data, list) else [data]
    for h in hosts:
        base = f"{'https' if str(h.get('port')) == '443' else 'http'}://{h.get('host')}:{h.get('port')}"
        for v in h.get("vulnerabilities", []) or []:
            msg = v.get("msg", "")
            key = re.sub(r"\s+", " ", NIKTO_PATH.sub("", msg)).strip()
            groups.setdefault(key, []).append((base + (v.get("url") or ""), v))
    out = []
    for key, items in groups.items():
        url, v = items[0]
        low = key.lower()
        sev = Severity.medium if any(k in low for k in ("inject", "remote", "traversal", "backdoor", "default password",
                                                         "admin", "exposed", "disclos")) else Severity.low
        urls = sorted({u for u, _ in items})
        many = len(items) > 10
        desc = key
        if many:
            desc += (f"\n\nReported for {len(items)} paths. When a web app returns HTTP 200 for every path "
                     "(single-page apps do), this is usually a false positive - verify a few manually.")
        elif spa:
            desc += ("\n\nThis target returns HTTP 200 for non-existent paths (single-page app), so nikto's "
                     "'found' result does not prove the file/endpoint actually exists — verify manually.")
        soft = many or spa  # unreliable on a 200-for-everything app
        # Keep the leading path in the title — grouping strips "/robots.txt:" to fold similar messages,
        # but a single-path finding must still read "/robots.txt: contains 1 entry…", not a bare clause.
        first_path = urlparse(url).path or ""
        if len(items) == 1 and first_path not in ("", "/") and first_path not in key:
            title = f"{first_path}: {key}"[:160]
        else:
            title = key[:140] + (f" ({len(items)} paths)" if len(items) > 1 else "")
        f = Finding(
            title=title,
            severity=Severity.info if soft and sev == Severity.low else sev,
            confidence=Confidence.low if soft else Confidence.medium, tool="nikto", rule_id=str(v.get("id", "")),
            category="web", description=desc, references=[],  # nikto's auto-refs are noisy/off-topic; RAG gives guidance by CWE
            evidence="\n".join(u for u in urls[:15]) if len(urls) > 1 else "",
            location=Location(url=url, method=v.get("method")),
        )
        # A large group of "file found" guesses (e.g. 70 backup/cert paths) on a catch-all app is noise:
        # nikto flagged them only because the app answers the same page for every path. Drop them to the
        # false-positive appendix (not just INFO) — the response for every one matches the catch-all page.
        if many:
            f.status = "likely_false_positive"
            f.triage_outcome = "false_positive"
            f.triage_note = (f"{len(items)} paths reported, but this app returns the same response for "
                             "non-existent paths, so these 'found' results don't prove the files exist.")
        out.append(f)
    return out


class NiktoScanner(Scanner):
    name = "nikto"
    needs = "web"
    min_profile = "standard"
    description = "Web server misconfiguration and dangerous files"

    def run(self, ctx):
        exe = require("nikto.pl")
        ensure_in_scope(ctx.base_url, ctx.settings)
        out = ctx.artifact("nikto.json")
        maxtime = {"quick": "10m", "standard": "20m", "full": "45m"}[ctx.profile]
        run(["perl", exe, "-h", ctx.base_url, "-Format", "json", "-output", str(out), "-ask", "no", "-nointeractive",
             "-maxtime", maxtime, "-Tuning", "x6"], ctx.settings.tool_timeout, ok_codes=None)
        if not out.exists() or not out.read_text().strip():
            return []
        text = out.read_text()
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = json.loads(text.rstrip().rstrip(",") + "]") if text.lstrip().startswith("[") else {}
        return parse_nikto(data, spa=_returns_200_for_anything(ctx.base_url))


def _returns_200_for_anything(base_url: str) -> bool:
    """Generic fake-page (soft-404 / catch-all) detector: request TWO different paths that cannot exist
    and compare what comes back. If both random paths return the same successful response (same status and
    near-identical body), the app serves a stand-in page for everything, so any tool's 'file found' result
    is unreliable. Covers both plain 200 catch-alls and 200-with-custom-page soft-404s — not just status."""
    import hashlib
    import secrets
    sigs = []
    for _ in range(2):
        probe = base_url.rstrip("/") + "/vulnscan-nope-" + secrets.token_hex(8) + ".html"
        try:
            r = httpx.get(probe, timeout=10, follow_redirects=True, verify=False)  # nosec B501 - reachability probe only
        except httpx.HTTPError:
            return False
        body = re.sub(r"\s+", " ", r.text or "").strip()
        sigs.append((r.status_code, len(body), hashlib.sha1(body[:4096].encode("utf-8", "ignore")).hexdigest()))  # nosec B324 - signature, not security
    (s0, l0, h0), (s1, l1, h1) = sigs
    # two distinct non-existent paths answered the same way, with a non-error status -> catch-all
    return s0 == s1 and s0 < 400 and (h0 == h1 or abs(l0 - l1) <= max(64, int(l0 * 0.05)))


# ============================================================ OWASP ZAP
ZAP_RISK = {"3": Severity.high, "2": Severity.medium, "1": Severity.low, "0": Severity.info,
            "High": Severity.high, "Medium": Severity.medium, "Low": Severity.low, "Informational": Severity.info}
ZAP_CONF = {"High": Confidence.high, "Confirmed": Confidence.high, "Medium": Confidence.medium, "Low": Confidence.low,
            "False Positive": Confidence.low}


def parse_zap_alerts(alerts: list[dict]) -> list[Finding]:
    """Group identical alerts (same rule + parameter) across URLs into one finding listing the affected URLs."""
    groups: dict[tuple, list[dict]] = {}
    for a in alerts:
        if a.get("confidence") == "False Positive":
            continue
        groups.setdefault((a.get("pluginId"), a.get("alert"), a.get("param") or ""), []).append(a)
    out = []
    for (plugin, _, param), items in groups.items():
        a = max(items, key=lambda x: ZAP_RISK.get(str(x.get("risk")), Severity.info).rank)
        # drop spider artifacts (stack-trace frames, node_modules paths, resolution loops)
        urls = sorted({u for u in (x.get("url", "").split("#")[0] for x in items if x.get("url"))
                       if not _is_noise_url(u)})
        cwe = a.get("cweid")
        # Pass ZAP's full attack detail to triage (the payload it sent, what matched, the parameter and
        # any extra note) — not just one field — so a SQLi/traversal verdict rests on the actual data
        # instead of "no evidence of query execution".
        detail = []
        if param:
            detail.append(f"parameter: {param}")
        if a.get("attack"):
            detail.append(f"attack payload: {a['attack']}")
        if a.get("evidence"):
            detail.append(f"matched in response: {a['evidence']}")
        if a.get("otherinfo"):
            detail.append(f"detail: {str(a['otherinfo'])[:300]}")
        if urls:
            detail.append(f"at: {urls[0]}")
        evidence = "; ".join(detail)
        if len(urls) > 1:
            evidence = (evidence + "\n\n" if evidence else "") + f"Affected URLs ({len(urls)}):\n" + "\n".join(urls[:15]) \
                + ("\n..." if len(urls) > 15 else "")
        out.append(Finding(
            title=(a.get("alert") or a.get("name", "")) + (f" ({len(urls)} URLs)" if len(urls) > 1 else ""),
            severity=ZAP_RISK.get(str(a.get("risk")), Severity.info),
            confidence=ZAP_CONF.get(a.get("confidence"), Confidence.medium), tool="zap",
            rule_id=f"zap-{plugin}", category="web", description=a.get("description", ""),
            evidence=evidence, remediation=a.get("solution", ""),
            references=[u for u in (a.get("reference") or "").split("\n") if u.startswith("http")][:4],
            cwe=[f"CWE-{cwe}"] if cwe and str(cwe) not in ("0", "-1") else [],
            location=Location(url=urls[0] if urls else a.get("url"), param=param or None, method=a.get("method")),
        ))
    return out


class ZapScanner(Scanner):
    name = "zap"
    needs = "web"
    heavy = True
    description = "OWASP ZAP: crawl + passive scan (quick) + active scan (standard/full)"

    def _api(self, c: httpx.Client, path: str, **params):
        r = c.get(path, params=params)
        r.raise_for_status()
        return r.json()

    def _wait(self, c, status_path, scan_id, label, ctx, limit_s):
        start = time.time()
        while time.time() - start < limit_s:
            if is_cancelled():
                raise ToolCancelled("zap cancelled")
            pct = int(self._api(c, status_path, scanId=scan_id).get("status", 0))
            if pct >= 100:
                return
            ctx.log(f"zap: {label} {pct}%")
            time.sleep(5)
        ctx.log(f"zap: {label} hit time limit, continuing with partial results")

    def run(self, ctx):
        ensure_in_scope(ctx.base_url, ctx.settings)
        key = ctx.settings.zap_api_key
        c = httpx.Client(base_url=ctx.settings.zap_url, params={"apikey": key}, timeout=60)
        try:
            self._api(c, "/JSON/core/view/version/")
        except httpx.HTTPError as e:
            c.close()
            raise ToolSkipped(f"ZAP is not reachable at {ctx.settings.zap_url} ({e.__class__.__name__})")
        try:
            self._api(c, "/JSON/core/action/newSession/", name=ctx.scan_id, overwrite="true")
            for i, (hk, hv) in enumerate(ctx.request.auth_headers.items()):
                self._api(c, "/JSON/replacer/action/addRule/", description=f"vulnscan-auth-{i}", enabled="true",
                          matchType="REQ_HEADER", matchRegex="false", matchString=hk, replacement=hv, initiators="")
            target = ctx.base_url
            self._api(c, "/JSON/core/action/accessUrl/", url=target, followRedirects="true")
            for doc in ctx.recon.get("api_docs", []):  # import OpenAPI/Swagger so API endpoints get tested too
                try:
                    self._api(c, "/JSON/openapi/action/importUrl/", url=target.rstrip("/") + doc, hostOverride="")
                    ctx.log(f"zap: imported API definition {doc}")
                except httpx.HTTPError:
                    ctx.log(f"zap: could not import API definition {doc}")
            limit = {"quick": 300, "standard": 900, "full": 1800}[ctx.profile]
            sid = self._api(c, "/JSON/spider/action/scan/", url=target, recurse="true", subtreeOnly="true",
                            maxChildren="" if ctx.profile == "full" else "50")["scan"]
            self._wait(c, "/JSON/spider/view/status/", sid, "spider", ctx, limit)
            urls = self._api(c, "/JSON/spider/view/results/", scanId=sid).get("results", [])
            ctx.add_urls(urls)
            ctx.log(f"zap: spider found {len(urls)} URLs")
            if ctx.profile == "full":
                try:
                    self._api(c, "/JSON/ajaxSpider/action/scan/", url=target, subtreeOnly="true")
                    t0 = time.time()
                    while time.time() - t0 < 600 and self._api(c, "/JSON/ajaxSpider/view/status/").get("status") == "running":
                        time.sleep(5)
                    self._api(c, "/JSON/ajaxSpider/action/stop/")
                except httpx.HTTPError:
                    ctx.log("zap: ajax spider unavailable")
            if ctx.profile != "quick":
                self._api(c, "/JSON/ascan/action/setOptionMaxScanDurationInMins/", Integer=str(limit // 60))
                # DOM XSS (40026) drives a headless browser: slow and memory hungry -> full profile only
                self._api(c, "/JSON/ascan/action/enableAllScanners/")
                if ctx.profile != "full":
                    self._api(c, "/JSON/ascan/action/disableScanners/", ids="40026")
                aid = self._api(c, "/JSON/ascan/action/scan/", url=target, recurse="true", inScopeOnly="false")["scan"]
                self._wait(c, "/JSON/ascan/view/status/", aid, "active scan", ctx, limit + 120)
            t0 = time.time()
            while time.time() - t0 < 300 and int(self._api(c, "/JSON/pscan/view/recordsToScan/").get("recordsToScan", 0)) > 0:
                time.sleep(3)
            alerts = self._api(c, "/JSON/core/view/alerts/", baseurl=target, start="0", count="5000").get("alerts", [])
            ctx.artifact("zap-alerts.json").write_text(json.dumps(alerts))
            return parse_zap_alerts(alerts)
        except httpx.TransportError as e:
            raise RuntimeError("ZAP stopped responding during the scan - usually out of memory. Raise the zap "
                               "service's mem_limit / _JAVA_OPTIONS -Xmx in docker-compose.yml.") from e
        finally:
            c.close()


# ============================================================ SQLMap (detection only)
def parse_sqlmap_csv(text: str) -> list[Finding]:
    out = []
    for row in csv.DictReader(text.splitlines()):
        url = row.get("Target URL") or row.get("target url")
        if not url or not row.get("Parameter"):
            continue
        out.append(Finding(
            title=f"SQL injection in parameter '{row['Parameter']}'", severity=Severity.critical,
            confidence=Confidence.high, tool="sqlmap", rule_id="sqli", category="web",
            description=f"SQLMap confirmed SQL injection ({row.get('Place')} parameter) using technique(s) "
                        f"{row.get('Technique(s)')}. An attacker can read or modify database contents.",
            evidence=row.get("Note(s)", ""), cwe=["CWE-89"],
            location=Location(url=url, param=row["Parameter"], method=row.get("Place")),
            remediation="Use parameterised queries / prepared statements or an ORM; never concatenate input into SQL.",
            references=["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
        ))
    return out


def pick_injection_candidates(urls, limit=30) -> list[str]:
    seen, picked = set(), []
    for u in sorted(urls):
        p = urlparse(u)
        if not p.query:
            continue
        key = (p.netloc, p.path, tuple(sorted(parse_qs(p.query).keys())))
        if key in seen:
            continue
        seen.add(key)
        picked.append(u)
        if len(picked) >= limit:
            break
    return picked


# Backend DBMS recognised from the SQL error a quote-breaking request provokes. Names are exactly what
# sqlmap's --dbms expects. Ordered most-specific first.
_DBMS_SIGNS = [
    ("sqlite", re.compile(r"SQLITE_ERROR|SQLite3?::|sqlite3\.|unrecognized token|org\.sqlite|SQLiteException", re.I)),
    ("mysql", re.compile(r"SQL syntax.*MySQL|MySqlException|valid MySQL result|mysql_fetch|MySQLSyntaxError", re.I)),
    ("postgresql", re.compile(r"PostgreSQL.*ERROR|pg_query|PSQLException|org\.postgresql|unterminated quoted string", re.I)),
    ("microsoft sql server", re.compile(r"Microsoft SQL (Server|Native)|ODBC SQL Server|SQLServerException|Unclosed quotation mark", re.I)),
    ("oracle", re.compile(r"ORA-\d{5}|Oracle error|OracleException|quoted string not properly terminated", re.I)),
]


class SqlmapScanner(Scanner):
    name = "sqlmap"
    needs = "web"
    stage = 2  # uses URLs discovered by ZAP
    min_profile = "standard"
    description = "Confirms SQL injection in discovered parameters (detection only, no data extraction)"

    def run(self, ctx):
        exe = require("sqlmap")
        ensure_in_scope(ctx.base_url, ctx.settings)
        outdir = ctx.artifact("sqlmap")
        results = ctx.artifact("sqlmap-results.csv")
        # --results-file accumulates every confirmed injection point across invocations; we parse it
        # once at the very end so a later pass that times out can never discard an earlier pass's hits.
        # --flush-session: never reuse a cached verdict from a previous run's session files, so each
        # scan genuinely re-tests the parameters instead of replaying an old "not injectable" result.
        base = ["--batch", "--threads", "4", "--timeout", "15", "--retries", "1", "--flush-session",
                "--output-dir", str(outdir), "--results-file", str(results), "--disable-coloring"]
        for k, v in ctx.request.auth_headers.items():
            base += ["--headers", f"{k}: {v}"]
        # Targeted runs pin a single known-injectable parameter. Keep the technique set to the ones that
        # actually apply (Boolean/Error/Union) and drop stacked (S) and time-based (T): T in particular
        # makes a level-5 run sleep for minutes on a parameter whose injection is error/union-based, which
        # earlier bloated the run. Match the proven-by-hand command (`--level 3`) so detection is quick.
        # No --smart: its heuristic pre-filter was skipping genuinely injectable params. -v 2 so the saved
        # transcript shows the payloads sqlmap sends.
        targeted = [*base, "--level", "3", "--risk", "2", "--technique", "BEU", "-v", "2"]
        # The broad crawl only probes unanticipated params, so keep it cheaper.
        broad = [*base, "--level", "3", "--risk", "2", "--technique", "BEU"]
        # Each pass is independent (one timing out never aborts the scanner), and the targeted passes are
        # the important ones, so give them a generous budget and only bound the broad crawl.
        t_full = ctx.settings.tool_timeout
        t_target = max(300, t_full // 2)
        t_broad = max(120, t_full // 4)

        # 0) BEST source of truth: injection points webprobe already CONFIRMED (its sqli-error GET params
        #    and sqli-auth-bypass login). Point sqlmap straight at the exact URL+param (and POST body), so
        #    it never has to discover endpoints — this is what makes it actually fire on apps where its own
        #    crawl/endpoint-guessing turns up nothing (every earlier run skipped and reported 0).
        confirmed_pts = ctx.recon.get("sqli_points") or []
        search_ep = login_ep = None
        if confirmed_pts:
            gp = next((p for p in confirmed_pts if p.get("method") == "GET"), None)
            pp = next((p for p in confirmed_pts if p.get("method") == "POST"), None)
            dbms = self._detect_dbms(ctx, gp["url"] if gp else None, pp["url"] if pp else None)
        else:
            # Fallback when webprobe confirmed nothing: the old endpoint guesses + crawl.
            search_ep = self._first_reachable(ctx, ["rest/products/search?q=test", "api/products/search?q=test", "search?q=test"])
            login_ep = _find_login_endpoint(ctx.base_url)
            dbms = self._detect_dbms(ctx, search_ep, login_ep)
        dbms_args = ["--dbms", dbms] if dbms else []
        if dbms:
            ctx.log(f"sqlmap: backend looks like {dbms} (from a SQL error signature) — pinning --dbms {dbms}")

        if confirmed_pts:
            ctx.log(f"sqlmap: targeting {len(confirmed_pts)} injection point(s) confirmed by webprobe")
            for i, pt in enumerate(confirmed_pts):
                argv = [exe, "-u", pt["url"]]
                shown = f"sqlmap -u {pt['url']}"
                if pt.get("data"):
                    argv += ["--data", pt["data"]]
                    shown += f" --data '{pt['data']}'"
                    if pt.get("content_type"):
                        argv += ["--headers", f"Content-Type: {pt['content_type']}"]
                if pt.get("param"):
                    argv += ["-p", pt["param"]]
                    shown += f" -p {pt['param']}"
                ctx.command(shown + " --level 3 --risk 2 --technique BEU" + (f" --dbms {dbms}" if dbms else ""))
                self._safe_run(ctx, [*argv, *targeted, *dbms_args], t_target, f"confirmed-{i + 1}")
        else:
            # 1) Targeted runs at guessed endpoints (a known GET search param and the JSON login body).
            if search_ep:
                ctx.command(f"sqlmap -u {search_ep} -p q --level 3 --risk 2 --technique BEU"
                            + (f" --dbms {dbms}" if dbms else ""))
                self._safe_run(ctx, [exe, "-u", search_ep, "-p", "q", *targeted, *dbms_args], t_target, "search")
            else:
                ctx.log("sqlmap: no reachable product-search endpoint found; skipping the -p q targeted run")
            if login_ep:
                ctx.command(f"sqlmap -u {login_ep} --data '{{\"email\":...,\"password\":...}}' -p email --level 3 --risk 2"
                            + (f" --dbms {dbms}" if dbms else ""))
                self._safe_run(ctx, [exe, "-u", login_ep, "--data", '{"email":"a@a.test","password":"x"}',
                                     "--headers", "Content-Type: application/json", "-p", "email",
                                     *targeted, *dbms_args], t_target, "login")
            else:
                ctx.log("sqlmap: no reachable login endpoint found; skipping the -p email targeted run")

        # 2) Broad pass over everything the crawl discovered, for parameters we didn't anticipate.
        candidates = [u for u in pick_injection_candidates(ctx.crawled_urls, 40 if ctx.profile == "full" else 20)
                      if urlparse(u).hostname == ctx.host]
        if candidates:
            listfile = ctx.artifact("sqlmap-targets.txt")
            listfile.write_text("\n".join(candidates))
            self._safe_run(ctx, [exe, "-m", str(listfile), *broad], t_broad, "crawl")
        elif not confirmed_pts and not (search_ep or login_ep):
            self._safe_run(ctx, [exe, "-u", ctx.base_url, "--crawl", "2", "--forms", *broad], t_broad, "crawl")
        return parse_sqlmap_csv(results.read_text()) if results.exists() else []

    @staticmethod
    def _detect_dbms(ctx, search_ep, login_ep):
        """Send one quote-breaking request to each known endpoint and read the backend DBMS off the SQL
        error it provokes, so sqlmap can be pinned to the right DBMS instead of mis-fingerprinting it."""
        probes = []
        if search_ep:
            probes.append(("GET", search_ep + "%27", None))          # q=test' -> SQL error
        if login_ep:
            probes.append(("POST", login_ep, {"email": "a@a.test'", "password": "x"}))
        if not probes:
            return None
        try:
            with httpx.Client(timeout=10, follow_redirects=True, verify=False,  # nosec B501 - error probe
                              headers=dict(ctx.request.auth_headers)) as c:
                for method, url, body in probes:
                    try:
                        r = c.post(url, json=body) if method == "POST" else c.get(url)
                    except httpx.HTTPError:
                        continue
                    text = r.text[:4000]
                    for name, rx in _DBMS_SIGNS:
                        if rx.search(text):
                            return name
        except httpx.HTTPError:
            return None
        return None

    @staticmethod
    def _safe_run(ctx, cmd, timeout, label=""):
        """Run one sqlmap pass; a timeout or crash in this pass is logged but must not abort the others,
        so confirmed injections already written to the shared results CSV are never lost. sqlmap's own
        transcript is saved to an artifact so we can see whether it actually sent payloads and how it
        fingerprinted the target when a run comes back empty."""
        try:
            proc = run(cmd, timeout, ok_codes=None)
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        except ToolCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - one pass failing should not sink the scanner
            ctx.log(f"sqlmap {label or 'run'}: did not complete ({exc})")
            return
        logname = f"sqlmap-{label or 'run'}.log"
        try:
            ctx.artifact(logname).write_text(out[-80000:])  # tail, so a chatty -v run can't bloat artifacts
        except OSError:
            pass
        low = out.lower()
        if "is vulnerable" in low or "sqlmap identified the following injection point" in low:
            ctx.log(f"sqlmap {label}: injection point reported (see {logname})")
        elif "do not appear to be injectable" in low or "does not appear to be injectable" in low:
            ctx.log(f"sqlmap {label}: sqlmap tested the parameter(s) but flagged none injectable (see {logname})")
        elif "all tested parameters" in low or "might not be injectable" in low:
            ctx.log(f"sqlmap {label}: no injection confirmed (see {logname})")
        else:
            ctx.log(f"sqlmap {label}: finished, no injection in results (see {logname})")

    @staticmethod
    def _first_reachable(ctx, paths: list[str]) -> str | None:
        """Return the first seed URL that responds (not 404), so sqlmap is pointed only at endpoints
        that actually exist on this target."""
        try:
            with httpx.Client(timeout=10, follow_redirects=True, verify=False,  # nosec B501 - reachability probe
                              headers=dict(ctx.request.auth_headers)) as c:
                for p in paths:
                    u = urljoin(ctx.base_url, p)
                    try:
                        if c.get(u).status_code != 404:
                            return u
                    except httpx.HTTPError:
                        continue
        except httpx.HTTPError:
            return None
        return None


_LOGIN_PATHS = ["/rest/user/login", "/api/login", "/login", "/api/auth/login", "/user/login", "/auth/login"]


def _find_login_endpoint(base_url: str) -> str | None:
    """Return the first login endpoint that exists (a POST gets something other than 404), so sqlmap
    can be pointed straight at its JSON body."""
    for p in _LOGIN_PATHS:
        url = base_url.rstrip("/") + p
        try:
            r = httpx.post(url, json={"email": "a@a.test", "password": "x"}, timeout=10,
                           follow_redirects=True, verify=False)  # nosec B501 - reachability probe
            if r.status_code != 404:
                return url
        except httpx.HTTPError:
            continue
    return None


# ============================================================ testssl.sh
def parse_testssl(data, host: str | None = None) -> list[Finding]:
    out = []
    items = data if isinstance(data, list) else data.get("scanResult", [])
    for i in items:
        sev = str(i.get("severity", "")).upper()
        if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            continue
        cves = [c for c in str(i.get("cve", "")).split() if c.startswith("CVE-")]
        cwe = [c for c in str(i.get("cwe", "")).split() if c.startswith("CWE-")]
        out.append(Finding(
            title=f"TLS: {i.get('id')} - {str(i.get('finding', ''))[:100]}", severity=Severity.parse(sev),
            confidence=Confidence.high, tool="testssl", rule_id=str(i.get("id")), category="tls",
            description=str(i.get("finding", "")), cve=cves, cwe=cwe or ["CWE-326"],
            location=Location(host=host or i.get("ip", "").split("/")[0], port=int(i["port"]) if str(i.get("port", "")).isdigit() else None),
            remediation="Disable legacy protocols/ciphers; use TLS 1.2+ with modern AEAD ciphers and a valid certificate.",
        ))
    return out


class TestsslScanner(Scanner):
    name = "testssl"
    needs = "web"
    min_profile = "standard"
    description = "TLS/SSL configuration, protocols, ciphers, certificate and known TLS vulnerabilities"

    def applicable(self, ctx):
        ok, why = super().applicable(ctx)
        if ok and not (ctx.base_url or "").startswith("https"):
            return False, "target is not HTTPS"
        return ok, why

    def run(self, ctx):
        exe = require("testssl.sh")
        ensure_in_scope(ctx.base_url, ctx.settings)
        p = urlparse(ctx.base_url)
        out = ctx.artifact("testssl.json")
        run([exe, "--jsonfile", str(out), "--quiet", "--warnings", "off", "--color", "0", "--sneaky",
             f"{p.hostname}:{p.port or 443}"], ctx.settings.tool_timeout, ok_codes=None)
        return parse_testssl(json.loads(out.read_text()), p.hostname) if out.exists() else []
