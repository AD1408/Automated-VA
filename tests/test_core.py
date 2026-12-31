import io
import json
import zipfile
from pathlib import Path

import pytest

from vulnscan.config import Settings
from vulnscan.correlate import merge
from vulnscan.ingest import IngestError, detect_kind, safe_extract_zip
from vulnscan.models import Finding, Location, Severity, TargetKind
from vulnscan.owasp import map_finding
from vulnscan.rag import get_kb
from vulnscan.recon import fingerprint_code
from vulnscan.scope import ScopeError, ensure_in_scope

FIX = Path(__file__).parent / "fixtures"


def test_detect_kind():
    assert detect_kind("https://github.com/OWASP/NodeGoat") == TargetKind.repo
    assert detect_kind("https://example.com") == TargetKind.url
    assert detect_kind("juice-shop:3000") == TargetKind.url


def test_severity_parse():
    assert Severity.parse("ERROR") == Severity.high
    assert Severity.parse(9.8) == Severity.critical
    assert Severity.parse("Negligible") == Severity.low


def _zip(entries: dict) -> io.BytesIO:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    b.seek(0)
    return b


def test_zip_slip_blocked(tmp_path):
    p = tmp_path / "evil.zip"
    p.write_bytes(_zip({"../../etc/evil.txt": "x"}).read())
    with pytest.raises(IngestError):
        safe_extract_zip(p, tmp_path / "out")


def test_zip_extract_single_root(tmp_path):
    p = tmp_path / "ok.zip"
    p.write_bytes(_zip({"proj/a.py": "print(1)", "proj/sub/b.txt": "hi"}).read())
    root = safe_extract_zip(p, tmp_path / "out")
    assert (root / "a.py").exists() and root.name == "proj"


def test_scope(tmp_path):
    s = Settings(data_dir=tmp_path, allowed_targets="juice-shop,*.lab.test,10.9.0.0/16")
    assert ensure_in_scope("http://juice-shop:3000", s) == "juice-shop"
    assert ensure_in_scope("https://app.lab.test", s) == "app.lab.test"
    assert ensure_in_scope("10.9.1.2", s) == "10.9.1.2"
    with pytest.raises(ScopeError):
        ensure_in_scope("http://169.254.169.254/latest", s)
    with pytest.raises(ScopeError):
        ensure_in_scope("https://example.org", s)
    with pytest.raises(ScopeError):
        ensure_in_scope("http://192.168.1.10", s)


def test_owasp_mapping():
    f = map_finding(Finding(title="x", tool="t", cwe=["CWE-89: SQL Injection"]))
    assert f.owasp == ["A05:2025"] and f.cwe == ["CWE-89"]
    f = map_finding(Finding(title="dep", tool="grype", category="dependency"))
    assert f.owasp == ["A03:2025"]
    f = map_finding(Finding(title="ssrf", tool="t", cwe=["CWE-918"]))
    assert f.owasp == ["A01:2025"]


def test_merge_dedupes_cross_tool():
    a = Finding(title="CVE-2023-1 in x", tool="nmap", cve=["CVE-2023-1"], severity=Severity.medium,
                location=Location(host="h", port=22, component="ssh", version="1"))
    b = a.model_copy(update={"tool": "openvas", "severity": Severity.high, "sources": []})
    out = merge([a, b])
    assert len(out) == 1 and out[0].severity == Severity.high and set(out[0].sources) == {"nmap", "openvas"}


def test_merge_collapses_sitewide_header_issues():
    """A missing CSP (or CORS, cross-domain JS...) is one site-wide issue even when a crawler
    reports it once per page, and even under different tool titles. But the same class on a
    *different host* must stay separate."""
    base = "https://shop.test"
    csp_a = Finding(title="Content Security Policy (CSP) Header Not Set", tool="zap",
                    severity=Severity.medium, location=Location(url=f"{base}/"))
    csp_b = Finding(title="CSP: Failure to Define Directive with No Fallback", tool="nuclei",
                    severity=Severity.low, location=Location(url=f"{base}/products"))
    csp_other = csp_a.model_copy(update={"location": Location(url="https://other.test/"), "sources": []})
    out = merge([csp_a, csp_b, csp_other])
    csps = [f for f in out if "csp" in f.title.lower() or "security policy" in f.title.lower()]
    assert len(csps) == 2  # one per host, pages collapsed
    collapsed = next(f for f in csps if "shop.test" in (f.location.url or ""))
    assert set(collapsed.sources) == {"zap", "nuclei"}


def test_merge_collapses_ftp_directory():
    """/ftp reported three times (once per file found) is one directory-exposure issue."""
    fs = [Finding(title=f"File readable via /ftp directory (/ftp/{n})", tool="webprobe",
                  severity=Severity.info, location=Location(url=f"https://shop.test/ftp/{n}"))
          for n in ("legal.md", "package.json.bak", "coupons_2013.md.bak")]
    out = merge(fs)
    assert len([f for f in out if "/ftp" in f.title]) == 1


def test_merge_keeps_per_file_evidence_and_max_severity():
    """Collapsing /ftp files must not lose the HIGH confidential file's proof (acquisitions.md
    regression): the merged finding is HIGH and still contains each file's evidence."""
    dir_f = Finding(title="Exposed file server directory (/ftp)", tool="webprobe", severity=Severity.info,
                    evidence="Index of /ftp", location=Location(url="https://shop.test/ftp/"))
    conf = Finding(title="Confidential document exposed (/ftp/acquisitions.md)", tool="webprobe",
                   severity=Severity.high, evidence="This document is confidential!",
                   location=Location(url="https://shop.test/ftp/acquisitions.md"))
    out = merge([dir_f, conf])
    ftp = [f for f in out if "/ftp" in f.title]
    assert len(ftp) == 1
    assert ftp[0].severity == Severity.high
    assert "confidential" in ftp[0].evidence.lower()  # acquisitions.md proof survived the merge


def test_nmap_relabels_web_port():
    """nmap's port-table guess (3000 -> 'ppp') must be corrected to http for the known web port."""
    from vulnscan.scanners.network import parse_nmap_xml
    xml = ('<nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/>'
           '<ports><port protocol="tcp" portid="3000"><state state="open"/>'
           '<service name="ppp"/></port></ports></host></nmaprun>')
    findings, services = parse_nmap_xml(xml, http_ports={3000})
    assert services[0]["service"] == "http"
    assert "ppp" not in findings[0].title and "http" in findings[0].title


def test_nullbyte_stays_separate_from_ftp():
    """The null-byte bypass is a distinct exploit with a distinct fix — it must NOT fold into the
    /ftp directory finding, but its two files must collapse into one HIGH finding."""
    ftp = Finding(title="Exposed file server directory (/ftp)", tool="webprobe", severity=Severity.high,
                  location=Location(url="https://shop.test/ftp/"))
    nb1 = Finding(title="Null-byte bypasses file-type filter, exposing backup file", tool="webprobe",
                  severity=Severity.high, rule_id="null-byte-filter-bypass", evidence="package.json.bak",
                  location=Location(url="https://shop.test/ftp/package.json.bak%2500.md"))
    nb2 = Finding(title="Null-byte bypasses file-type filter, exposing backup coupon file", tool="webprobe",
                  severity=Severity.high, rule_id="null-byte-filter-bypass", evidence="coupons",
                  location=Location(url="https://shop.test/ftp/coupons_2013.md.bak%2500.md"))
    out = merge([ftp, nb1, nb2])
    nulls = [f for f in out if "null-byte" in f.title.lower()]
    ftps = [f for f in out if f.title.startswith("Exposed file server")]
    assert len(nulls) == 1 and len(ftps) == 1          # distinct issues, not merged together
    assert "coupons" in nulls[0].evidence and "package.json" in nulls[0].evidence  # both files kept


def test_merge_collapses_referrer_policy_and_zap_cors():
    """Referrer-Policy from nikto + http_checks collapse; ZAP's 'Cross-Domain Misconfiguration'
    (its name for CORS) folds with nikto's CORS."""
    rp = [Finding(title="Missing Referrer-Policy header", tool="http_checks", severity=Severity.info,
                  location=Location(url="https://shop.test/")),
          Finding(title="Suggested security header missing: Referrer-Policy", tool="nikto", severity=Severity.low,
                  location=Location(url="https://shop.test/"))]
    assert len([f for f in merge(rp) if "referrer" in f.title.lower()]) == 1
    cors = [Finding(title="Cross-Domain Misconfiguration", tool="zap", severity=Severity.medium,
                    location=Location(url="https://shop.test/")),
            Finding(title="Retrieved access-control-allow-origin header", tool="nikto", severity=Severity.low,
                    location=Location(url="https://shop.test/"))]
    assert len(merge(cors)) == 1


def test_merge_prefers_first_party_headline():
    """When our own check (http_checks) and a third-party scanner (nikto) report the same header issue,
    the merged finding keeps OUR clean title and OUR severity, not nikto's raw string / higher number."""
    ours = Finding(title="Missing Referrer-Policy header", tool="http_checks", severity=Severity.info,
                   location=Location(url="https://shop.test/"))
    nik = Finding(title="Suggested security header missing: referrer-policy.", tool="nikto",
                  severity=Severity.low, location=Location(url="https://shop.test/"))
    out = merge([nik, ours])  # nikto first, to prove order does not matter
    rp = [f for f in out if "referrer" in f.title.lower()]
    assert len(rp) == 1
    assert rp[0].title == "Missing Referrer-Policy header"
    assert rp[0].severity == Severity.info
    # priority order: http_checks/webprobe > zap/nuclei > nikto, regardless of severity numbers
    zap = Finding(title="Cross-Domain Misconfiguration", tool="zap", severity=Severity.medium,
                  location=Location(url="https://shop.test/"))
    nik_cors = Finding(title="retrieved access-control-allow-origin header.", tool="nikto", severity=Severity.high,
                       location=Location(url="https://shop.test/"))
    out2 = merge([nik_cors, zap])
    assert len(out2) == 1
    assert out2[0].title == "Cross-Domain Misconfiguration"  # zap outranks nikto even though nikto said HIGH


def test_cors_without_credentials_downgraded_not_fp():
    """CORS reflecting arbitrary origins without credentials is a real (low) finding, decided in code,
    never a false positive — and the verdict is deterministic."""
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="CORS policy reflects arbitrary origins", tool="http_checks", severity=Severity.medium,
                rule_id="cors-reflect", evidence="Access-Control-Allow-Origin: *; Allow-Credentials: False",
                location=Location(url="https://shop.test/"))
    heuristic_triage([f])
    assert f.status == "open"                       # NOT a false positive
    assert f.severity == Severity.low               # downgraded, not dropped
    assert f.triage_outcome == "downgraded"
    assert "credentials" in f.triage_note.lower()


def test_cors_with_credentials_not_downgraded():
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="CORS policy reflects arbitrary origins", tool="http_checks", severity=Severity.high,
                rule_id="cors-reflect", evidence="Access-Control-Allow-Origin: evil; Allow-Credentials: True",
                location=Location(url="https://shop.test/"))
    heuristic_triage([f])
    assert f.severity == Severity.high              # credentials allowed -> real high impact, untouched
    assert f.triage_outcome != "downgraded"


def test_socketio_sid_is_false_positive():
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="Session ID in URL Rewrite", tool="zap", severity=Severity.medium,
                location=Location(url="https://shop.test/socket.io/?EIO=4&transport=polling&sid=abc123"))
    heuristic_triage([f])
    assert f.status == "likely_false_positive"
    assert f.triage_outcome == "false_positive"


def test_informational_header_downgraded_to_info():
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="Uncommon header 'x-recruiting' found", tool="nikto", severity=Severity.low,
                location=Location(url="https://shop.test/"))
    heuristic_triage([f])
    assert f.severity == Severity.info
    assert f.triage_outcome == "confirmed"


def test_tool_self_gets_false_positive_outcome():
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="ZAP is out of date", tool="zap", severity=Severity.medium,
                location=Location(url="https://shop.test/"))
    heuristic_triage([f])
    assert f.status == "likely_false_positive" and f.triage_outcome == "false_positive"


def test_outdated_js_detection():
    from vulnscan.scanners.web import detect_outdated_js
    from vulnscan.models import Location as L
    html = '<script src="https://code.jquery.com/jquery-2.2.4.min.js"></script>'
    out = detect_outdated_js(html, L(url="https://shop.test/"), "http_checks")
    assert any("jQuery 2.2.4" in f.title and "A03:2025" in f.owasp and f.category == "dependency" for f in out)
    # a current version is not flagged
    assert detect_outdated_js('<script src="/jquery-3.7.1.min.js">', L(url="x"), "http_checks") == []


def test_merge_dedups_directory_listing_across_tools_same_path():
    url = "http://dvwa/config/"
    fs = [
        Finding(title="Directory listing", tool="nuclei", severity=Severity.medium, rule_id="dir-listing",
                cwe=["CWE-548"], location=Location(url=url)),
        Finding(title="Directory Browsing", tool="zap", severity=Severity.low, rule_id="zap-0",
                cwe=[], location=Location(url=url)),
        Finding(title="Directory indexing found", tool="nikto", severity=Severity.low, rule_id="nikto-x",
                location=Location(url=url)),
    ]
    out = merge(fs)
    dir_findings = [f for f in out if "directory" in f.title.lower() or "indexing" in f.title.lower()]
    assert len(dir_findings) == 1  # three tools, one issue at one path
    assert set(dir_findings[0].sources) == {"nuclei", "zap", "nikto"}


def test_directory_listing_merges_by_cwe548_across_tools():
    # nikto's vague wording lacks "listing" but carries CWE-548 -> still folds with nuclei at same path
    fs = [
        Finding(title="Directory listing", tool="nuclei", severity=Severity.medium, rule_id="dir",
                cwe=["CWE-548"], location=Location(url="http://dvwa/config/")),
        Finding(title="Configuration information may be available", tool="nikto", severity=Severity.low,
                rule_id="nikto-c", cwe=["CWE-548"], location=Location(url="http://dvwa/config/")),
    ]
    out = [f for f in merge(fs) if "CWE-548" in f.cwe]
    assert len(out) == 1 and set(out[0].sources) == {"nuclei", "nikto"}


def test_outdated_server_note_folds_into_cve_rollup():
    rollup = Finding(title="Outdated Apache httpd on port 80: 120 CVEs (version-based, unconfirmed)",
                     tool="nmap", severity=Severity.high, unconfirmed=True, rule_id="outdated-service-http-80",
                     cve=["CVE-2021-1"], location=Location(host="dvwa", port=80))
    nikto = Finding(title="Apache appears to be outdated", tool="nikto", severity=Severity.medium,
                    rule_id="nikto-apache", location=Location(url="http://dvwa/"))
    out = merge([rollup, nikto])
    assert len(out) == 1 and out[0].unconfirmed and "nikto" in out[0].sources


def test_jquery_outdated_not_folded_into_server_rollup():
    rollup = Finding(title="Outdated Apache httpd on port 80: 5 CVEs (version-based, unconfirmed)",
                     tool="nmap", severity=Severity.high, unconfirmed=True, rule_id="outdated-service-http-80",
                     cve=["CVE-2021-1"], location=Location(host="dvwa", port=80))
    jq = Finding(title="Outdated jQuery library", tool="http_checks", severity=Severity.medium,
                 cwe=["CWE-1104"], location=Location(url="http://dvwa/"))
    assert len(merge([rollup, jq])) == 2  # a JS dependency is a different issue


def test_default_login_card_fixed_up_at_birth():
    # the nuclei parser corrects mapping/wording so guidance (attached before triage) uses CWE-1392
    from vulnscan.scanners.web import parse_nuclei
    line = json.dumps({"template-id": "dvwa-default-login", "matched-at": "http://dvwa/login.php",
                       "info": {"name": "DVWA Default Login", "severity": "critical",
                                "description": "A test application for security professionals.",
                                "remediation": "Remove the secret from git history.",
                                "classification": {"cwe-id": ["CWE-798"]}}})
    f = parse_nuclei([line])[0]
    assert f.cwe == ["CWE-1392"]                      # default credentials, not CWE-798
    assert "git history" not in f.remediation.lower() and "default account" in f.remediation.lower()
    assert "test application" not in f.description.lower()


def test_default_login_severity_floored_but_critical_preserved():
    from vulnscan.correlate import heuristic_triage
    crit = Finding(title="DVWA Default Login", tool="nuclei", severity=Severity.critical,
                   rule_id="dvwa-default-login", verified_by_tool=True, location=Location(url="http://dvwa/login.php"))
    low = Finding(title="Some Default Login", tool="nuclei", severity=Severity.low,
                  rule_id="x-default-login", verified_by_tool=True, location=Location(url="http://x/"))
    heuristic_triage([crit, low], log=lambda *a: None)
    assert crit.severity == Severity.critical and low.severity == Severity.high


def test_redaction_does_not_leak_value_or_field_name():
    from vulnscan.scrub import redact
    out, n = redact("password=password&user=admin")
    assert n >= 1
    assert "5e884898" not in out                      # no sha256 prefix of "password"
    assert out.startswith("password=[REDACTED")       # the field NAME is kept, only the value redacted
    assert "=password" not in out                      # the value itself is gone


def test_admin_login_page_is_info_not_fp():
    from vulnscan.correlate import heuristic_triage
    # nikto's real wording has a slash that broke the old regex
    for title in ("Admin login page/section found.", "Login page found", "Admin interface found"):
        f = Finding(title=title, tool="nikto", severity=Severity.low, rule_id="nikto-admin",
                    location=Location(url="http://dvwa/login.php"))
        heuristic_triage([f], log=lambda *a: None)
        assert f.severity == Severity.info and f.status == "open" and f.triage_outcome == "confirmed", title


def test_directory_listings_collapse_sitewide_listing_all_paths():
    # All directory-listing findings on a host collapse into ONE finding that lists every affected path.
    fs = [
        Finding(title="Directory listing", tool="nuclei", severity=Severity.medium, rule_id="d",
                location=Location(url="http://dvwa/config/")),
        Finding(title="Directory Browsing", tool="zap", severity=Severity.low, rule_id="zap-0",
                location=Location(url="http://dvwa/docs/")),
        Finding(title="Directory indexing found", tool="nikto", severity=Severity.low, rule_id="n",
                location=Location(url="http://dvwa/dvwa/")),
    ]
    out = [f for f in merge(fs) if "CWE-548" in f.cwe]
    assert len(out) == 1
    ev = out[0].evidence
    assert "/config/" in ev and "/docs/" in ev and "/dvwa/" in ev  # all paths listed in the one finding
    assert out[0].title == "Directory listing enabled (3 locations)"      # neutral title, not a template name
    loc = out[0].location.file or out[0].location.url or out[0].location.host or out[0].location.component
    assert "/config/" in loc and "/docs/" in loc and "/dvwa/" in loc      # location field lists every path


def test_merge_dedups_samesite_cookie_despite_different_cwe():
    fs = [
        Finding(title="Cookie without SameSite Attribute", tool="zap", severity=Severity.low, rule_id="zap-10054",
                cwe=["CWE-1275"], location=Location(url="http://dvwa/", param="PHPSESSID")),
        Finding(title="Cookie No SameSite flag", tool="nikto", severity=Severity.low, rule_id="nikto-c",
                cwe=["CWE-614"], location=Location(url="http://dvwa/login.php", param="security")),
    ]
    cookie = [f for f in merge(fs) if "samesite" in f.title.lower()]
    assert len(cookie) == 1  # same hygiene issue, different CWE tags -> still one finding


def test_verified_default_login_floored_to_high():
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="DVWA Default Login", tool="nuclei", severity=Severity.low, rule_id="dvwa-default-login",
                verified_by_tool=True, location=Location(url="http://dvwa/login.php"))
    heuristic_triage([f], log=lambda *a: None)
    assert f.severity == Severity.high and f.status == "open"


def test_unconfirmed_rollup_not_promoted_by_kev(monkeypatch):
    import vulnscan.correlate as C
    f = Finding(title="Outdated Apache: 3 CVEs", tool="nmap", severity=Severity.low, unconfirmed=True,
                cve=["CVE-2017-1", "CVE-2017-2"], cve_cvss={"CVE-2017-1": 9.8, "CVE-2017-2": 5.0},
                location=Location(host="h", port=80))
    s = Settings()
    monkeypatch.setattr(C, "_kev_set", lambda _s: {"CVE-2017-1"})
    monkeypatch.setattr(s, "enrich_online", True, raising=False)
    C.enrich([f], s, log=lambda *a: None)
    assert f.kev is True
    assert f.severity == Severity.low           # stays low: unconfirmed, not promoted to HIGH by KEV
    # refs are exactly the ranked top CVEs (no extras), KEV-first
    assert f.references == ["https://nvd.nist.gov/vuln/detail/CVE-2017-1",
                            "https://nvd.nist.gov/vuln/detail/CVE-2017-2"]
    assert f.cve[0] == "CVE-2017-1" and "KEV" in f.evidence  # KEV CVE ranked first


def test_login_reason_reported_on_failure():
    from vulnscan.auth import establish_session
    from vulnscan.models import WebAuth
    # unreachable host -> we get a non-empty reason, not a silent failure
    hdrs, ok, reason = establish_session(WebAuth(login_url="http://127.0.0.1:1/login", username="x", password="y"),
                                         log=lambda *a: None)
    assert ok is False and reason and "failed" in reason.lower()


def test_openvas_resolves_any_hostname_to_ip(monkeypatch):
    from vulnscan.scanners import network
    ips = {"dvwa": "172.18.0.8", "juice-shop": "172.18.0.6", "example.com": "93.184.216.34"}
    monkeypatch.setattr(network.socket, "gethostbyname", lambda h: ips.get(h, h))
    logs = []
    # resolution is generic now — every docker service name AND external host maps to its IP
    assert network._openvas_target_host("dvwa", logs.append) == "172.18.0.8"
    assert network._openvas_target_host("juice-shop", logs.append) == "172.18.0.6"
    assert network._openvas_target_host("example.com", logs.append) == "93.184.216.34"
    # an address is handed through unchanged (no pointless re-resolve)
    assert network._openvas_target_host("10.0.0.5", logs.append) == "10.0.0.5"


def test_openvas_resolution_falls_back_to_name_when_unresolvable(monkeypatch):
    from vulnscan.scanners import network
    def boom(_h):
        raise OSError("Name or service not known")
    monkeypatch.setattr(network.socket, "gethostbyname", boom)
    assert network._openvas_target_host("juice-shop", lambda *_: None) == "juice-shop"  # graceful


def test_nikto_keeps_leading_path_in_title():
    from vulnscan.scanners.web import parse_nikto
    data = {"host": "juice-shop", "port": "3000", "vulnerabilities": [
        {"id": "1", "url": "/robots.txt", "msg": "/robots.txt: contains 1 entry which should be manually viewed."},
    ]}
    out = parse_nikto(data, spa=False)
    assert len(out) == 1
    assert out[0].title.startswith("/robots.txt:")  # subject not cut off


def test_nikto_bulk_file_guesses_go_to_fp_appendix():
    from vulnscan.scanners.web import parse_nikto
    vulns = [{"id": "999", "url": f"/172.18.0.6.{i}.tar.lzma",
              "msg": f"/172.18.0.6.{i}.tar.lzma: Potentially interesting backup/cert file found."}
             for i in range(70)]
    out = parse_nikto({"host": "juice-shop", "port": "3000", "vulnerabilities": vulns}, spa=True)
    assert len(out) == 1                                   # grouped into one
    assert out[0].status == "likely_false_positive"       # dropped to the appendix, not shown as a finding
    assert "70 paths" in out[0].title


def _ov_result(name, sev, qod_type, qod_val, cve="", desc="", oid="1.2.3", host="172.18.0.8"):
    refs = f'<refs><ref type="cve" id="{cve}"/></refs>' if cve else "<refs/>"
    return (f'<result><name>{name}</name><severity>{sev}</severity>'
            f'<qod><value>{qod_val}</value><type>{qod_type}</type></qod>'
            f'<nvt oid="{oid}">{refs}<tags>summary=x</tags><solution>fix</solution></nvt>'
            f'<port>80/tcp</port><host>{host}</host><description>{desc}</description></result>')


def test_openvas_qod_classification():
    import xml.etree.ElementTree as ET
    from vulnscan.scanners.network import parse_openvas_results
    xml = "<report>" + "".join([
        _ov_result("Apache HTTP Server &lt; 2.4.49", "7.5", "remote_banner", 80, cve="CVE-2021-1", desc="Installed version: 2.4.25 Fixed version: 2.4.49"),
        _ov_result("Apache mod_auth 2.4.x", "9.8", "remote_banner_unreliable", 30, cve="CVE-2021-2", desc="Fixed version: 2.4.52"),
        _ov_result("Apache RCE actively tested", "9.8", "remote_vul", 99, cve="CVE-2021-3"),
        _ov_result("Debian GNU/Linux 9 End Of Life", "10.0", "remote_banner", 80),
        _ov_result("TCP timestamps", "2.6", "remote_banner", 80),
    ]) + "</report>"
    results = ET.fromstring(xml).findall("result")
    out = parse_openvas_results(results)
    banner = [f for f in out if (f.rule_id or "").startswith("outdated-service-openvas")]
    assert len(banner) == 1 and banner[0].unconfirmed is True       # two banner checks folded into one
    assert banner[0].evidence.count("•") == 2                        # one line per NVT
    assert "CVE-2021-1" in banner[0].cve and "CVE-2021-2" in banner[0].cve
    confirmed = [f for f in out if "actively tested" in f.title]
    assert len(confirmed) == 1 and confirmed[0].unconfirmed is False and confirmed[0].verified_by_tool is True
    eol = [f for f in out if "End Of Life" in f.title]
    assert len(eol) == 1 and eol[0].unconfirmed is False            # EOL kept as its own real finding
    ts = [f for f in out if "timestamp" in f.title.lower()]
    assert len(ts) == 1 and ts[0].severity == Severity.info         # timestamp demoted to INFO


def test_prioritise_sorts_by_severity_then_confirmed():
    from vulnscan.correlate import prioritise
    fs = [
        Finding(title="unconf crit", tool="openvas", severity=Severity.critical, unconfirmed=True),
        Finding(title="conf high", tool="zap", severity=Severity.high),
        Finding(title="conf crit", tool="zap", severity=Severity.critical),
    ]
    order = [f.title for f in prioritise(fs)]
    assert order == ["conf crit", "unconf crit", "conf high"]  # severity first, confirmed before unconfirmed


def test_sqlmap_targets_webprobe_confirmed_points(monkeypatch, tmp_path):
    from vulnscan.scanners import web as webmod
    monkeypatch.setattr(webmod, "require", lambda *_a, **_k: "sqlmap")
    monkeypatch.setattr(webmod, "ensure_in_scope", lambda *_a, **_k: None)

    class Ctx:
        base_url = "http://juice-shop:3000"
        host = "juice-shop"
        profile = "standard"
        crawled_urls = []
        recon = {"sqli_points": [
            {"url": "http://juice-shop:3000/rest/products/search?q=test", "param": "q", "method": "GET"},
            {"url": "http://juice-shop:3000/rest/user/login", "param": "email", "method": "POST",
             "data": '{"email":"a@a.test","password":"x"}', "content_type": "application/json"},
        ]}
        class request:  # noqa: N801
            auth_headers = {}
        settings = type("S", (), {"tool_timeout": 600})()
        def artifact(self, n): return tmp_path / n
        def log(self, *_a, **_k): pass
        def command(self, *_a, **_k): pass

    runs = []
    sc = webmod.SqlmapScanner()
    monkeypatch.setattr(sc, "_detect_dbms", lambda *_a, **_k: "sqlite")
    monkeypatch.setattr(sc, "_safe_run", lambda ctx, argv, t, label: runs.append((label, argv)))
    sc.run(Ctx())

    labels = [lbl for lbl, _ in runs]
    assert "confirmed-1" in labels and "confirmed-2" in labels   # both confirmed points were targeted
    get_argv = next(a for lbl, a in runs if lbl == "confirmed-1")
    assert "-u" in get_argv and "http://juice-shop:3000/rest/products/search?q=test" in get_argv
    assert get_argv[get_argv.index("-p") + 1] == "q"
    post_argv = next(a for lbl, a in runs if lbl == "confirmed-2")
    assert "--data" in post_argv and "--dbms" in post_argv       # POST body + pinned dbms forwarded


def test_nmap_collapses_version_cves_into_one_unconfirmed():
    from vulnscan.scanners.network import parse_nmap_xml
    out = ("CVE-2021-1234\t9.8\nCVE-2021-5678\t7.5\nCVE-2021-9012\t5.0")
    xml = ('<nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/><ports>'
           '<port protocol="tcp" portid="80"><state state="open"/>'
           '<service name="http" product="Apache httpd" version="2.4.25"/>'
           f'<script id="vulners" output="{out}"/></port></ports></host></nmaprun>')
    findings, _ = parse_nmap_xml(xml, http_ports={80})
    cve_findings = [f for f in findings if f.cve]
    assert len(cve_findings) == 1                      # collapsed, not three separate CVEs
    f = cve_findings[0]
    assert f.unconfirmed is True
    assert set(f.cve) == {"CVE-2021-1234", "CVE-2021-5678", "CVE-2021-9012"}
    assert "3 known CVEs" in f.title and f.severity == Severity.critical  # top CVSS drives the shown severity


def test_unconfirmed_excluded_from_summary_counts():
    from vulnscan.correlate import executive_summary
    findings = [
        Finding(title="Outdated Apache httpd: 50 known CVEs", tool="nmap", severity=Severity.critical,
                unconfirmed=True, location=Location(host="h", port=80)),
        Finding(title="Missing Content-Security-Policy header", tool="http_checks", severity=Severity.medium,
                location=Location(url="http://h/")),
    ]
    txt = executive_summary({"target": "h"}, findings, Settings())
    assert "0 critical" in txt and "1 medium" in txt       # the unconfirmed critical is not counted
    assert "unconfirmed" in txt.lower()


def test_tool_verified_findings_protected():
    from vulnscan.correlate import _verified_by_tool
    assert _verified_by_tool(Finding(title="DVWA Default Login", tool="nuclei", rule_id="dvwa-default-login"))
    assert _verified_by_tool(Finding(title="SQLi", tool="sqlmap", rule_id="sqli"))
    assert _verified_by_tool(Finding(title="auth bypass", tool="webprobe", rule_id="sqli-auth-bypass"))
    assert not _verified_by_tool(Finding(title="Missing header", tool="nikto", rule_id="x"))


def test_nuclei_evidence_is_populated_and_verified():
    from vulnscan.scanners.web import parse_nuclei
    line = json.dumps({"template-id": "dvwa-default-login", "matched-at": "http://dvwa/login.php",
                       "matcher-name": "default-creds", "info": {"name": "DVWA Default Login", "severity": "high"}})
    out = parse_nuclei([line])
    assert len(out) == 1
    assert out[0].evidence and out[0].verified_by_tool is True
    assert "login.php" in out[0].evidence


def test_login_hidden_fields_parsed():
    from vulnscan.auth import _hidden_fields
    html = '<form><input type="hidden" name="user_token" value="abc123"><input name="username"></form>'
    assert _hidden_fields(html) == {"user_token": "abc123"}


def test_dbms_signature_detection():
    """A SQLite error string in a response is recognised, so sqlmap can be pinned with --dbms."""
    from vulnscan.scanners.web import _DBMS_SIGNS
    def detect(text):
        return next((name for name, rx in _DBMS_SIGNS if rx.search(text)), None)
    assert detect('{"error":{"message":"SQLITE_ERROR: unrecognized token: \\"\'\\""}}') == "sqlite"
    assert detect("You have an error in your SQL syntax; MySQL server version") == "mysql"
    assert detect("ORA-00933: SQL command not properly ended") == "oracle"
    assert detect('{"products":[]}') is None  # a clean response pins nothing


def test_stack_frame_urls_filtered():
    from vulnscan.scanners.base import _is_stack_frame, _is_noise_url
    assert _is_stack_frame("https://shop.test/build/routes/fileServer.js:43:13")
    assert not _is_stack_frame("https://shop.test/rest/products/search?q=test")
    # server-internal source/dependency folders leaked in a stack trace are not browsable routes
    assert _is_noise_url("https://shop.test/juice-shop/build/routes/search.js")
    assert _is_noise_url("https://shop.test/juice-shop/node_modules/express/lib/router/index.js")
    assert _is_noise_url("https://shop.test/assets/public/assets/public/favicon.ico")  # resolution loop
    assert not _is_noise_url("https://shop.test/rest/admin/application-configuration")


def test_private_ip_folds_into_colocated_exposure():
    """A private-IP / info-disclosure finding on the SAME url as a real exposure is evidence of what
    that endpoint leaks, not a separate issue — it folds into the more-severe finding."""
    url = "https://shop.test/rest/admin/application-configuration"
    expo = Finding(title="Admin application configuration readable without authentication",
                   tool="webprobe", severity=Severity.high, rule_id="exposure/rest/admin/application-configuration",
                   evidence='"application": {...}', location=Location(url=url))
    ip = Finding(title="Private IP Disclosure", tool="nikto", severity=Severity.low,
                 evidence="192.168.99.100", location=Location(url=url))
    out = merge([expo, ip])
    assert not any("Private IP" in f.title for f in out)          # standalone disclosure gone
    folded = next(f for f in out if "Admin application" in f.title)
    assert "192.168.99.100" in folded.evidence                    # its detail kept as evidence
    assert "nikto" in folded.sources                              # tool credited


def test_tool_self_not_merged_into_real_finding():
    """'ZAP is out of date' attached to /api-docs must NOT fold into the Swagger exposure: it is
    flagged as a scanner-self FP before merge and stays its own (appendix) finding."""
    from vulnscan.correlate import prefilter_tool_self
    url = "https://shop.test/api-docs"
    swagger = Finding(title="API documentation / Swagger exposed", tool="webprobe", severity=Severity.low,
                      cwe=["CWE-200"], owasp=["A02:2025"], location=Location(url=url))
    zap_ood = Finding(title="ZAP is out of date", tool="zap", severity=Severity.medium, cwe=["CWE-1104"],
                      references=["https://www.zaproxy.org/download/"], location=Location(url=url))
    findings = [swagger, zap_ood]
    prefilter_tool_self(findings)
    out = merge(findings)
    sw = next(f for f in out if "Swagger" in f.title)
    assert sw.cwe == ["CWE-200"]                                   # ZAP's CWE-1104 did not leak in
    assert "A03:2025" not in sw.owasp                              # nor its A03 mapping
    assert "zap" not in sw.sources                                 # nor zap as a source
    assert not any("zaproxy.org" in r for r in sw.references)      # nor the ZAP download link
    ood = next(f for f in out if "out of date" in f.title.lower())
    assert ood.status == "likely_false_positive"                   # still in the FP appendix, on its own


def test_merge_keeps_disjoint_cwe_findings_separate():
    """Two findings in the same canonical class on the same URL but with disjoint CWEs are different
    issues (CWE-200 vs CWE-1104) and must not be merged just because they share a URL."""
    url = "https://shop.test/api-docs"
    a = Finding(title="API documentation / Swagger exposed", tool="webprobe", severity=Severity.low,
                cwe=["CWE-200"], location=Location(url=url))
    b = Finding(title="Swagger UI uses an outdated component", tool="nuclei", severity=Severity.medium,
                cwe=["CWE-1104"], location=Location(url=url))
    assert len(merge([a, b])) == 2
    # but when one side has no CWE they are still allowed to collapse
    c = Finding(title="API documentation / Swagger exposed", tool="webprobe", severity=Severity.low,
                cwe=["CWE-200"], location=Location(url=url))
    d = Finding(title="OpenAPI spec reachable", tool="nikto", severity=Severity.low, location=Location(url=url))
    assert len(merge([c, d])) == 1


def test_private_ip_on_other_url_stays_separate():
    """A disclosure on a different url must NOT be folded into an unrelated exposure."""
    expo = Finding(title="Admin application configuration readable without authentication",
                   tool="webprobe", severity=Severity.high,
                   location=Location(url="https://shop.test/rest/admin/application-configuration"))
    ip = Finding(title="Private IP Disclosure", tool="nikto", severity=Severity.low,
                 location=Location(url="https://shop.test/some/other/page"))
    out = merge([expo, ip])
    assert any("Private IP" in f.title for f in out)


def test_hsts_on_http_is_false_positive():
    """A 'missing HSTS' flag on a plain-HTTP URL is moot — the real issue is the lack of HTTPS."""
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="Strict-Transport-Security Header Not Set", tool="zap", severity=Severity.low,
                location=Location(url="http://shop.test/"))
    heuristic_triage([f], log=lambda *a, **k: None)
    assert f.status == "likely_false_positive"


def test_tool_self_findings_suppressed():
    """'ZAP is Out of Date' describes the scanner, not the target — must not be a reported vuln."""
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="The OWASP ZAP version is out of date", tool="zap", severity=Severity.low,
                location=Location(url="https://shop.test/"))
    heuristic_triage([f], log=lambda *a, **k: None)
    assert f.status == "likely_false_positive"


def test_clickjacking_on_api_endpoint_suppressed():
    from vulnscan.correlate import heuristic_triage
    f = Finding(title="Missing Anti-clickjacking Header", tool="zap", severity=Severity.medium,
                location=Location(url="https://shop.test/socket.io/?EIO=4&transport=polling"))
    heuristic_triage([f], log=lambda *a, **k: None)
    assert f.status == "likely_false_positive"


def test_guidance_requires_exact_id_match():
    """Guidance is attached only on an exact CWE/OWASP/LLM id match — never by fuzzy similarity,
    so a finding whose ids have no KB page gets nothing rather than wrong advice."""
    kb = get_kb()
    f = Finding(title="Some obscure thing", tool="t", cwe=["CWE-99999"], owasp=["A99:2025"])
    assert kb.for_finding(f) == []


def test_result_funnel():
    """build_result must record how raw tool output reconciles to the final findings,
    so the live (raw) counter and the triaged counts never look contradictory."""
    from vulnscan.models import ToolRun, ToolStatus
    from vulnscan.pipeline import build_result
    fs = [Finding(title="SQLi", tool="semgrep", severity=Severity.high, category="code",
                  location=Location(file="app/main.py", line=10), description="x")]
    tr = [ToolRun(tool="semgrep", status=ToolStatus.ok, findings=40)]
    funnel = {"raw_signals": 44, "excluded_paths": 40, "deduped": 3, "findings": 1}
    r = build_result({"scan_id": "t", "kind": "repo"}, {}, tr, fs, "s", funnel)
    assert r["summary"]["funnel"] == funnel
    # funnel must balance: raw − excluded − deduped == distinct findings
    f = r["summary"]["funnel"]
    assert f["raw_signals"] - f["excluded_paths"] - f["deduped"] == f["findings"]
    # older scans with no funnel captured still build cleanly
    r2 = build_result({"scan_id": "t", "kind": "url"}, {}, [], [], "s")
    assert r2["summary"]["funnel"] == {}


def test_coverage_credits_producing_tool():
    """A category with a finding must never read 'not tested', and must credit the tool that
    actually produced it (not only the statically-listed coverage tools)."""
    from vulnscan.pipeline import _coverage
    f = Finding(title="Session ID in URL", tool="webprobe", severity=Severity.medium,
                owasp=["A07:2025"], location=Location(url="https://shop.test/"), status="open")
    f.sources = ["webprobe"]
    cov = _coverage([f], ran_ok={"webprobe"})
    assert cov["A07:2025"]["findings"] == 1
    assert "webprobe" in cov["A07:2025"]["tested_by"]  # credited, so never "not tested"


def test_recon_fixture():
    r = fingerprint_code(FIX / "vulnapp")
    assert "python" in r["languages"]
    assert r["uses_llm"] and "openai" in r["ai_libraries"]
    assert "dockerfile" in r["iac"]
    assert "flask" in r["frameworks"]


def test_rag_lookup():
    kb = get_kb()
    f = Finding(title="SQL injection", tool="t", cwe=["CWE-89"], owasp=["A05:2025"])
    heads = [c.heading for c in kb.for_finding(f)]
    assert any("CWE-89" in h for h in heads)
    f = Finding(title="Prompt injection", tool="t", owasp_llm=["LLM01:2025"])
    assert kb.for_finding(f)[0].heading.startswith("LLM01")


def test_runner_cancel_kills_process():
    import threading, time
    from vulnscan.runner import run, ToolCancelled
    flag = {"stop": False}
    threading.current_thread().cancel = lambda: flag["stop"]
    def stop_soon():
        time.sleep(1); flag["stop"] = True
    threading.Thread(target=stop_soon, daemon=True).start()
    t0 = time.time()
    try:
        run(["sleep", "30"], timeout=60, poll=0.3)
        assert False, "should have been cancelled"
    except ToolCancelled:
        pass
    finally:
        threading.current_thread().cancel = None
    assert time.time() - t0 < 5  # killed quickly, not after 30s


def test_runner_timeout_kills_process():
    import threading, time
    from vulnscan.runner import run
    threading.current_thread().cancel = None
    t0 = time.time()
    try:
        run(["sleep", "30"], timeout=1, poll=0.3)
        assert False
    except RuntimeError as e:
        assert "timed out" in str(e)
    assert time.time() - t0 < 5


def test_scrub_secrets():
    from vulnscan.scrub import redact
    cases = [
        "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "OPENAI_API_KEY=sk-abc123def456ghi789jkl012mno345",
        "password: hunter2very-secret-value",
    ]
    for c in cases:
        out, n = redact(c)
        assert n >= 1 and "REDACTED" in out
    assert redact("nothing secret here")[1] == 0
    # keyword=value keeps the key name
    out, _ = redact("api_key=abcdef1234567890")
    assert "api_key" in out and "abcdef1234567890" not in out


def test_api_key_constant_time():
    import hmac
    assert hmac.compare_digest("abc", "abc")
    assert not hmac.compare_digest("abc", "abd")


def test_exclude_paths():
    from vulnscan.ingest import path_excluded, DEFAULT_EXCLUDES
    assert path_excluded("tests/fixtures/vulnapp/requirements.txt", DEFAULT_EXCLUDES)
    assert path_excluded("demo/chatbot/app.py", DEFAULT_EXCLUDES)
    assert not path_excluded("vulnscan/api.py", DEFAULT_EXCLUDES)


def test_heuristic_triage():
    from vulnscan.correlate import heuristic_triage
    from vulnscan.models import Finding, Location, Severity
    placeholder = Finding(title="secret", tool="gitleaks", category="secret", severity=Severity.high, evidence='token = "your-token-here"', location=Location(file="c.py"))
    real = Finding(title="secret", tool="gitleaks", category="secret", severity=Severity.high, evidence='k = "sk-live9fj2kfjekfjekfj20fjslfkj"', location=Location(file="p.py"))
    testcode = Finding(title="sqli", tool="semgrep", category="code", severity=Severity.medium, location=Location(file="tests/test_x.py"))
    heuristic_triage([placeholder, real, testcode])
    assert placeholder.status == "likely_false_positive"
    assert real.status == "open"
    assert testcode.status == "likely_false_positive"
    # vulnerable deps inside bundled fixtures must not inflate a real scan, even at critical severity
    fixture_dep = Finding(title="CVE in flask", tool="grype", category="dependency", severity=Severity.critical, location=Location(file="tests/fixtures/vulnapp/requirements.txt"))
    prod_dep = Finding(title="CVE in flask", tool="grype", category="dependency", severity=Severity.critical, location=Location(file="requirements.txt"))
    heuristic_triage([fixture_dep, prod_dep])
    assert fixture_dep.status == "likely_false_positive"
    assert prod_dep.status == "open"
    # generated/vendored/minified code and doc/sample/lockfile "secrets" are suppressed...
    vendored = Finding(title="eval", tool="semgrep", category="code", severity=Severity.high, location=Location(file="vendor/x.js"))
    minified = Finding(title="xss", tool="semgrep", category="code", severity=Severity.medium, location=Location(file="static/app.min.js"))
    readme_sec = Finding(title="key", tool="gitleaks", category="secret", severity=Severity.high, evidence="token = your-token-here", location=Location(file="README.md"))
    envex_sec = Finding(title="key", tool="gitleaks", category="secret", severity=Severity.high, evidence="API_KEY=", location=Location(file=".env.example"))
    # ...but a REAL high-entropy credential is kept even in a README, and real prod code is kept
    real_in_readme = Finding(title="key", tool="gitleaks", category="secret", severity=Severity.high, evidence="AKIAIOSFODNN7EXAMPLE1", location=Location(file="README.md"))
    prod_code = Finding(title="sqli", tool="semgrep", category="code", severity=Severity.high, location=Location(file="app/views.py"))
    heuristic_triage([vendored, minified, readme_sec, envex_sec, real_in_readme, prod_code])
    assert vendored.status == "likely_false_positive" and minified.status == "likely_false_positive"
    assert readme_sec.status == "likely_false_positive" and envex_sec.status == "likely_false_positive"
    assert real_in_readme.status == "open" and prod_code.status == "open"


def test_remediation_engine(tmp_path):
    from vulnscan.remediate import remediate, zip_dir
    src = tmp_path / "proj"; src.mkdir()
    (src / "requirements.txt").write_text("flask==1.0\nrequests==2.19.0\n")
    (src / "app.py").write_text(
        'API_KEY = "sk-abcdefghijklmnopqrstuvwxyz1234567890"\n'
        'data = yaml.load(f)\n'
        'r = requests.get(u, verify=False)\n')
    findings = [
        Finding(title="CVE in flask", tool="grype", category="dependency", severity=Severity.high,
                fixed_version="1.1.1, 2.0.0", location=Location(component="flask", version="1.0", file="requirements.txt")),
        Finding(title="Hard-coded secret", tool="gitleaks", category="secret", severity=Severity.high,
                rule_id="openai-key", location=Location(file="app.py", line=1)),
        Finding(title="insecure yaml.load", tool="semgrep", category="code", severity=Severity.medium,
                rule_id="yaml_unsafe_load", location=Location(file="app.py", line=2)),
        Finding(title="verify=False", tool="bandit", category="code", severity=Severity.high,
                rule_id="request-with-http-verify-false", evidence="verify=False", location=Location(file="app.py", line=3)),
        Finding(title="SQLi", tool="webprobe", category="web", severity=Severity.critical,
                location=Location(url="http://t/login"), remediation="Parameterize queries."),
        Finding(title="fp secret", tool="gitleaks", category="secret", status="likely_false_positive",
                severity=Severity.high, location=Location(file="app.py", line=1)),
    ]
    out = tmp_path / "rem"
    rep = remediate(src, findings, out, log=lambda m: None)
    assert rep["counts"]["auto_fixed"] == 4  # flask bump, secret, yaml, verify
    fixed = (out / "remediated")
    assert "flask>=1.1.1" in (fixed / "requirements.txt").read_text()
    app = (fixed / "app.py").read_text()
    assert "sk-abcdefghij" not in app and "os.getenv(" in app
    assert "yaml.safe_load(" in app and "verify=True" in app
    assert (fixed / ".env.example").exists()
    # the web SQLi is surfaced for review, the false positive is skipped
    rt = [r["title"] for r in rep["needs_review"]]
    assert "SQLi" in rt and "fp secret" not in rt
    # every unfixable finding must explain WHY it can't be auto-fixed
    sqli = next(r for r in rep["needs_review"] if r["title"] == "SQLi")
    assert sqli["reason"] and "no source file" in sqli["reason"].lower()
    # original is preserved untouched (rollback), and a patch exists
    assert "sk-abcdefghij" in (out / "original" / "app.py").read_text()
    assert (out / "remediation.patch").read_text().strip()
    zp = zip_dir(fixed, out / "remediated.zip")
    assert zp.exists() and zp.stat().st_size > 0


def test_remediation_dockerfile(tmp_path):
    from vulnscan.remediate import remediate
    src = tmp_path / "repo"; src.mkdir()
    (src / "Dockerfile").write_text("FROM python:3.11\nCOPY . .\nCMD [\"python\",\"app.py\"]\n")
    findings = [
        Finding(title="Image user should not be 'root'", tool="trivy", category="iac", severity=Severity.high,
                rule_id="AVD-DS-0002", location=Location(file="Dockerfile", line=1)),
        Finding(title="No HEALTHCHECK defined", tool="trivy", category="iac", severity=Severity.low,
                rule_id="AVD-DS-0026", location=Location(file="Dockerfile", line=1)),
    ]
    rep = remediate(src, findings, tmp_path / "rem", log=lambda m: None)
    assert rep["counts"]["auto_fixed"] == 2 and rep["counts"]["needs_review"] == 0
    d = (tmp_path / "rem" / "remediated" / "Dockerfile").read_text()
    assert "USER 10001" in d and "HEALTHCHECK" in d
    # hardening goes before the final CMD so earlier build steps keep root
    assert d.index("USER 10001") < d.index('CMD ["python"')
    # a non-Dockerfile IaC finding is left for manual review
    (src / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
    rep2 = remediate(src, [Finding(title="S3 bucket public", tool="trivy", category="iac",
                                   severity=Severity.high, rule_id="AVD-AWS-0086",
                                   location=Location(file="main.tf", line=1))], tmp_path / "rem2", log=lambda m: None)
    assert rep2["counts"]["auto_fixed"] == 0 and rep2["counts"]["needs_review"] == 1


def test_remediation_version_pick():
    from vulnscan.remediate import _pick_fixed_version
    assert _pick_fixed_version("1.1.1, 2.0.0", "1.0") == "1.1.1"
    assert _pick_fixed_version("2.20.0", "2.19.0") == "2.20.0"
    assert _pick_fixed_version("1.0.5, 1.2.0, 0.9", "1.1.0") == "1.2.0"
    assert _pick_fixed_version(None, "1.0") is None


def test_learned_accuracy_model():
    from vulnscan.ml import predict_true_positive, get_model
    assert get_model() is not None  # shipped baseline exists
    tp = predict_true_positive({"severity": "critical", "confidence": "high", "tool": "webprobe",
        "category": "web", "sources": ["webprobe"], "cve": [], "cvss": None, "epss": None, "kev": False,
        "evidence": "token issued", "title": "SQL injection", "location": {"file": None}})
    fp = predict_true_positive({"severity": "medium", "confidence": "low", "tool": "semgrep",
        "category": "code", "sources": ["semgrep"], "cve": [], "cvss": None, "epss": None, "kev": False,
        "evidence": "x", "title": "sqli", "location": {"file": "tests/test_x.py"}})
    assert tp > 0.8 and fp < 0.3


def test_design_review_not_auto_false_positive():
    from vulnscan.models import Finding, Location, Severity
    from vulnscan.correlate import score_accuracy
    # architectural design-review hypotheses must be 'needs review', never auto-dismissed as FP
    f = Finding(title="[Design review] Missing Authentication on Job Endpoints", tool="llm_design_review",
                category="design", severity=Severity.high, location=Location(file="app/main.py", line=81))
    score_accuracy([f])
    assert f.verdict == "uncertain" and f.status == "open" and f.confidence_score >= 30
    # but a reviewer can still dismiss it, and that sticks
    f.user_verdict = "dismissed"
    score_accuracy([f])
    assert f.verdict == "false_positive" and f.status == "likely_false_positive"


def test_offline_assistant():
    from vulnscan.assistant import offline_answer
    result = {
        "meta": {"target": "acme/app"},
        "summary": {"risk": "high", "counts": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
                    "accuracy": {"scan_confidence": 72, "flagged_false_positives": 1, "confidence": {"band": "Moderate"}}},
        "audit": {"PCI DSS": {"score": 40, "posture": "weak", "gaps": 6, "total": 12}},
        "findings": [
            {"id": "a", "title": "SQL injection in login", "severity": "critical", "status": "open", "risk_score": 140,
             "category": "code", "location": {"file": "auth.py", "line": 4}, "remediation": "Use parameterised queries.",
             "cwe": ["CWE-89"], "owasp": ["A03:2025"], "owasp_llm": [], "snippet": "q = 'SELECT ...' + uid"},
            {"id": "b", "title": "verbose banner", "severity": "info", "status": "likely_false_positive",
             "verdict": "false_positive", "triage_note": "informational only", "category": "web",
             "location": {"url": "http://t/"}, "cwe": [], "owasp": [], "owasp_llm": []},
        ],
    }
    # summary mentions risk + counts
    assert "HIGH" in offline_answer("give me a summary", result)[0]
    # prioritise surfaces the critical with its fix
    assert "SQL injection" in offline_answer("what should I fix first?", result)[0]
    # false positives path finds the flagged one
    assert "verbose banner" in offline_answer("which are false positives?", result)[0]
    # compliance path reads the audit
    assert "PCI DSS" in offline_answer("am I PCI compliant?", result)[0]
    # named-finding explanation includes the fix + snippet
    ans = offline_answer("explain the SQL injection in login and how to fix it", result)[0]
    assert "parameterised" in ans and "CWE-89" in ans
    # works with no scan at all (concept via KB)
    assert offline_answer("what is cross-site scripting?", None)[0]


def test_apply_single_finding(tmp_path):
    from vulnscan.remediate import apply_single, rebuild_patch
    from vulnscan.models import Finding, Location, Severity
    src = tmp_path / "proj"; src.mkdir()
    (src / "app.py").write_text("import yaml\nx = yaml.load(open('c'))\nr = get(u, verify=False)\n")
    out = tmp_path / "rem"
    f_yaml = Finding(title="yaml.load", tool="semgrep", category="code", severity=Severity.high,
                     rule_id="yaml_unsafe_load", location=Location(file="app.py", line=2))
    f_web = Finding(title="SQLi", tool="webprobe", category="web", severity=Severity.critical,
                    location=Location(url="http://t"))
    f_fp = Finding(title="x", tool="semgrep", category="code", severity=Severity.low,
                   status="likely_false_positive", location=Location(file="app.py", line=2))
    r1 = apply_single(src, f_yaml, out)
    assert r1["fixed"] and r1["file"] == "app.py" and r1["diff"]
    assert "yaml.safe_load(" in (out / "remediated" / "app.py").read_text()
    # original tree is preserved untouched (rollback baseline)
    assert "yaml.load(" in (out / "original" / "app.py").read_text()
    # a live-site finding and an FP both decline with a reason, not a crash
    assert apply_single(src, f_web, out)["fixed"] is False
    assert apply_single(src, f_fp, out)["fixed"] is False
    assert rebuild_patch(out, ["app.py"]).strip()


def test_snippet_extraction_and_scrub(tmp_path):
    from vulnscan.correlate import attach_snippets
    from vulnscan.scrub import scrub_findings
    from vulnscan.models import Finding, Location, Severity
    d = tmp_path / "s"; d.mkdir()
    (d / "a.py").write_text("one\ntwo\nAPI='sk-abcdefghij1234567890abcd'\nfour\nfive\n")
    f = Finding(title="secret", tool="gitleaks", category="secret", severity=Severity.high,
                location=Location(file="a.py", line=3))
    assert attach_snippets([f], d) == 1
    assert f.snippet_start == 1 and "two" in f.snippet  # context captured around line 3
    scrub_findings([f])
    assert "sk-abcdefghij" not in f.snippet and "[REDACTED:" in f.snippet  # secret never persisted


def test_scan_confidence_model():
    from vulnscan.models import Finding, Location, Severity
    from vulnscan.correlate import score_accuracy, accuracy_summary
    # one strong critical + one solid high, buried under info-level noise
    fs = [
        Finding(title="RCE", tool="grype", sources=["grype", "trivy"], category="dependency", severity=Severity.critical,
                cve=["CVE-2024-1"], cvss=9.8, epss=0.7, kev=True, fixed_version="2.0",
                evidence="pkg x 1.0", location=Location(component="x", version="1.0")),
        Finding(title="SQLi", tool="webprobe", sources=["webprobe"], category="web", severity=Severity.high,
                evidence="error-based", location=Location(url="http://t/p")),
    ]
    for i in range(8):
        fs.append(Finding(title=f"minor {i}", tool="nikto", sources=["nikto"], category="web",
                          severity=Severity.info, location=Location(url=f"http://t/{i}")))
    score_accuracy(fs)
    a = accuracy_summary(fs)
    conf = a["confidence"]
    # the risk-weighted scan confidence must NOT equal the flat mean, and must beat it here
    # (the flat mean is dragged down by the 8 info findings; risk-weighting lifts the real signal)
    assert a["scan_confidence"] != a["mean_confidence"]
    assert a["scan_confidence"] > a["mean_confidence"]
    assert conf["components"]["n_open"] == 10
    assert conf["band"] in ("High", "Moderate", "Mixed", "Low")
    assert "not a flat average" in conf["method"]
    assert conf["model_trained"] is True  # ships a baseline fp_model.json
