"""Network / host scanners: Nmap (+vulners NSE) and OpenVAS (Greenbone Community Edition)."""
from __future__ import annotations

import os
import re
import socket
import time
try:
    from defusedxml import ElementTree as ET  # hardened XML parsing (blocks XXE/entity bombs)
except ImportError:  # pragma: no cover
    import xml.etree.ElementTree as ET  # nosec B405 - fallback only; defusedxml used when installed
from pathlib import Path
from urllib.parse import urlparse

from ..models import Confidence, Finding, Location, Severity
from ..runner import ToolNotInstalled, ToolSkipped, require, run
from ..scope import ensure_in_scope
from .base import ScanContext, Scanner

# DVWA (and only DVWA, by default) runs as a Docker service whose name the Greenbone scanner cannot
# resolve across container networks, so OpenVAS reports "target reached: no" on a name it can't look up.
# For these hosts ONLY, resolve the name to an IP from the worker (which shares the targets' Docker DNS)
# and hand OpenVAS the address. Every other target — real websites, juice-shop, anything else — is left
# exactly as-is. Override the set with OPENVAS_RESOLVE_HOSTS (comma-separated) if other service names
# need the same treatment.
_OPENVAS_RESOLVE_HOSTS = {
    h.strip().lower() for h in os.getenv("OPENVAS_RESOLVE_HOSTS", "dvwa").split(",") if h.strip()
}


def _openvas_target_host(host: str, log) -> str:
    """Return the host OpenVAS should scan: the original host for everything except the opt-in docker
    service names (DVWA by default), which are resolved to an IP the scanner can actually route to."""
    if host.lower() not in _OPENVAS_RESOLVE_HOSTS:
        return host  # all other targets are untouched
    try:
        ip = socket.gethostbyname(host)
    except OSError as e:  # noqa: BLE001 - fall back to the name; the diagnostic will explain any failure
        log(f"openvas: could not resolve {host!r} to an IP ({e}); handing the scanner the name as-is")
        return host
    if ip == host:
        return host
    log(f"openvas: resolved {host!r} -> {ip} so the Greenbone scanner (on a separate container network) "
        "can reach it by address instead of a docker service name it can't look up")
    return ip


RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 1521: "Oracle DB", 2375: "Docker API (unauthenticated)",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB", 5601: "Kibana", 8500: "Consul", 2379: "etcd", 10250: "Kubelet",
}
CVE_LINE = re.compile(r"(CVE-\d{4}-\d{4,7})\s+(\d{1,2}\.\d)")


def parse_nmap_xml(xml_text: str, http_ports: set[int] | None = None) -> tuple[list[Finding], list[dict]]:
    findings, services = [], []
    http_ports = http_ports or set()
    root = ET.fromstring(xml_text)  # nosec B314 - parsed with defusedxml (hardened against XXE)
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("address")
        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else (addr.get("addr") if addr is not None else "?")
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            pnum, proto = int(port.get("portid")), port.get("protocol")
            svc = port.find("service")
            sname = svc.get("name", "") if svc is not None else ""
            # nmap falls back to its port-number table ("3000 -> ppp") when -sV can't fingerprint the
            # banner. If we already know this port serves the web app, trust that over the stale guess.
            if pnum in http_ports and sname not in ("http", "https", "http-alt", "http-proxy", "https-alt"):
                sname = "https" if (svc is not None and svc.get("tunnel") == "ssl") else "http"
            product = " ".join(x for x in (svc.get("product", ""), svc.get("version", "")) if x) if svc is not None else ""
            services.append({"host": hostname, "port": pnum, "proto": proto, "service": sname, "product": product,
                             "tunnel": svc.get("tunnel") if svc is not None else None})
            sev = Severity.medium if pnum in RISKY_PORTS else Severity.info
            findings.append(Finding(
                title=f"Open port {pnum}/{proto} ({RISKY_PORTS.get(pnum, sname or 'unknown')})",
                severity=sev, confidence=Confidence.high, tool="nmap", rule_id=f"open-port-{pnum}", category="network",
                description=(f"Service '{sname}' {product}".strip() + " is reachable."
                             + (" This service type should normally not be exposed to untrusted networks." if pnum in RISKY_PORTS else "")),
                location=Location(host=hostname, port=pnum, component=sname, version=product or None),
                remediation="Close the port or restrict it with a firewall/security group if it does not need to be public." if pnum in RISKY_PORTS else "",
            ))
            # Collapse vulners' version-matched CVEs into ONE unconfirmed finding per service, instead of
            # emitting dozens of low-confidence CVEs that would otherwise dominate the severity counts and
            # the executive summary. These are banner-version matches: the distro may have back-ported the
            # fix without bumping the version, and many CVEs apply only when a specific module is enabled.
            cves: list[tuple[str, float]] = []
            seen = set()
            for script in port.findall("script[@id='vulners']"):
                for cve, score in CVE_LINE.findall(script.get("output", "")):
                    if cve in seen:
                        continue
                    seen.add(cve)
                    cves.append((cve, float(score)))
            if cves:
                cves.sort(key=lambda x: -x[1])
                top = cves[0][1]
                ids = [c for c, _ in cves]
                cve_cvss = {c: s for c, s in cves}
                shown = ", ".join(f"{c} (CVSS {s})" for c, s in cves[:15])
                findings.append(Finding(
                    title=f"Outdated {product or sname} on port {pnum}: {len(cves)} known CVEs (version-based, unconfirmed)",
                    severity=Severity.parse(top), confidence=Confidence.low, tool="nmap",
                    rule_id=f"outdated-service-{sname}-{pnum}", category="network", cve=ids[:60], cvss=top,
                    unconfirmed=True, cve_cvss=cve_cvss,
                    description=(f"nmap matched {len(cves)} CVE(s) against the detected version '{product}' by its "
                                 "banner alone. Banner matches are UNCONFIRMED: the distribution may have "
                                 "back-ported security fixes without changing the version string, and many of "
                                 "these CVEs apply only when a specific module (mod_proxy, mod_lua, HTTP/2, ...) "
                                 "is enabled, which was not checked. Treat as a strong signal to update, and "
                                 "confirm individual CVEs with OpenVAS or a version-aware authenticated check."),
                    evidence=f"Top CVEs by CVSS: {shown}" + (f" … and {len(cves) - 15} more" if len(cves) > 15 else ""),
                    references=[f"https://nvd.nist.gov/vuln/detail/{ids[0]}"],
                    location=Location(host=hostname, port=pnum, component=sname, version=product or None),
                    remediation=(f"Upgrade {product or sname} to a current release. Before acting on any single CVE, "
                                 "confirm it affects this build (enabled modules, distro backports)."),
                ))
    return findings, services


class NmapScanner(Scanner):
    name = "nmap"
    needs = "web"
    description = "Port/service discovery + CVE lookup for detected versions (vulners NSE)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        exe = require("nmap")
        ensure_in_scope(ctx.host, ctx.settings)
        ports = {"quick": ["--top-ports", "100"], "standard": ["--top-ports", "1000"], "full": ["-p-"]}[ctx.profile]
        out = ctx.artifact("nmap.xml")
        run([exe, "-sV", "-Pn", "-T4", "--open", *ports, "--script", "vulners", "--script-args", "mincvss=5.0",
             "-oX", str(out), ctx.host], ctx.settings.tool_timeout)
        # the scan target's own web port is known to be HTTP(S) — pass it so nmap's port-table guess
        # (e.g. 3000 -> "ppp") doesn't mislabel it.
        wp = urlparse(ctx.base_url).port or (443 if (ctx.base_url or "").startswith("https") else 80)
        findings, services = parse_nmap_xml(out.read_text(), http_ports={wp})
        ctx.recon["services"] = services
        return findings


# ---------------------------------------------------------------- OpenVAS
FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
ALL_IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"


def _tag(tags: str, key: str) -> str:
    for part in (tags or "").split("|"):
        if part.startswith(key + "="):
            return part[len(key) + 1:]
    return ""


def parse_openvas_results(results) -> list[Finding]:
    """`results` is an iterable of lxml/ElementTree <result> elements."""
    out = []
    for r in results:
        sev = float(r.findtext("severity") or 0)
        if sev <= 0:
            continue
        nvt = r.find("nvt")
        tags = nvt.findtext("tags") if nvt is not None else ""
        cves = [ref.get("id") for ref in (nvt.findall("refs/ref") if nvt is not None else []) if ref.get("type") == "cve"]
        urls = [ref.get("id") for ref in (nvt.findall("refs/ref") if nvt is not None else []) if ref.get("type") == "url"]
        port_s = r.findtext("port") or ""
        pm = re.match(r"(\d+)/", port_s)
        host_el = r.find("host")
        host = (host_el.text or "").strip() if host_el is not None else None
        out.append(Finding(
            title=r.findtext("name") or "OpenVAS finding", severity=Severity.parse(sev), confidence=Confidence.high,
            tool="openvas", rule_id=nvt.get("oid") if nvt is not None else "", category="network",
            description="\n".join(x for x in (_tag(tags, "summary"), _tag(tags, "insight"), _tag(tags, "impact")) if x),
            evidence=(r.findtext("description") or "").strip(),
            remediation=(nvt.findtext("solution") if nvt is not None else "") or _tag(tags, "solution"),
            references=urls[:5], cve=cves[:20], cvss=sev,
            location=Location(host=host, port=int(pm.group(1)) if pm else None),
        ))
    return out


class OpenVASScanner(Scanner):
    name = "openvas"
    needs = "web"
    min_profile = "full"
    heavy = True
    description = "Deep network vulnerability scan (Greenbone Community Edition)"

    def applicable(self, ctx):
        ok, why = super().applicable(ctx)
        if not ok:
            return ok, why
        # Decide up front, before the scan reaches this scanner's stage: if the Greenbone socket is not
        # mounted there is nothing to connect to, so skip immediately instead of sitting in the queue.
        if not Path(ctx.settings.gvm_socket).exists():
            return False, ("Greenbone socket is not mounted into the worker — start Greenbone and bring the "
                           "stack up with both compose files (scripts/openvas.sh up, or scripts/up.sh / up.ps1).")
        return True, ""

    def run(self, ctx):
        try:
            from gvm.connections import UnixSocketConnection
            from gvm.errors import GvmError
            from gvm.protocols.gmp import Gmp
            from gvm.transforms import EtreeCheckCommandTransform
        except ImportError as e:
            raise ToolNotInstalled("python-gvm not installed") from e
        if not Path(ctx.settings.gvm_socket).exists():
            raise ToolSkipped(
                "OpenVAS not connected: the Greenbone socket is not mounted into the worker. "
                "Start Greenbone and bring the stack up with both files: "
                "scripts/openvas.sh up  (or scripts/up.sh / up.ps1).")
        ensure_in_scope(ctx.host, ctx.settings)
        conn = UnixSocketConnection(path=ctx.settings.gvm_socket, timeout=600)
        with Gmp(connection=conn, transform=EtreeCheckCommandTransform()) as gmp:
            try:
                gmp.authenticate(ctx.settings.gvm_username, ctx.settings.gvm_password)
            except GvmError as e:
                raise ToolSkipped(
                    "OpenVAS authentication failed: the worker's GVM_PASSWORD does not match the "
                    "Greenbone admin password. Sync them with one command — "
                    "'bash scripts/openvas.sh reset-password' — then recreate the worker. "
                    f"({e})") from e
            name = f"vulnscan-{ctx.scan_id}"
            scan_host = _openvas_target_host(ctx.host, ctx.log)
            target_kw = {"name": name, "hosts": [scan_host], "port_list_id": ALL_IANA_TCP}
            # For the resolved docker targets (DVWA) force "consider alive": a container often doesn't
            # answer OpenVAS's default ping (ICMP/ARP), which otherwise makes the scanner declare the host
            # dead and skip it ("target reached: no") even once it's on the right network. Other targets
            # keep the default alive test, so nothing changes for real websites.
            if scan_host != ctx.host:
                try:
                    from gvm.protocols.gmp.requests import AliveTest  # modern python-gvm
                except ImportError:  # pragma: no cover
                    try:
                        from gvm.protocols.gmp import AliveTest  # type: ignore
                    except ImportError:
                        AliveTest = None  # type: ignore
                if AliveTest is not None:
                    target_kw["alive_test"] = AliveTest.CONSIDER_ALIVE
                    ctx.log("openvas: using alive-test 'consider alive' for the resolved docker target")
            target_id = gmp.create_target(**target_kw).get("id")
            task_id = gmp.create_task(name=name, config_id=FULL_AND_FAST, target_id=target_id,
                                      scanner_id=OPENVAS_SCANNER).get("id")
            report_id = gmp.start_task(task_id).xpath("report_id/text()")[0]
            ctx.log(f"openvas: task {task_id} started (report {report_id})")
            deadline = time.time() + max(ctx.settings.tool_timeout, 4 * 3600)
            status = ""
            while time.time() < deadline:
                t = gmp.get_task(task_id)
                status = (t.xpath("task/status/text()") or [""])[0]
                progress = (t.xpath("task/progress/text()") or ["?"])[0]
                if status in ("Done", "Stopped", "Interrupted"):
                    break
                ctx.log(f"openvas: {status} {progress}%")
                time.sleep(30)
            # min_qod=30 (not 70): version/banner-based detections — exactly what flags an outdated
            # Apache/service — run at QoD ~30 ("remote_banner_unreliable"); a 70 floor silently drops
            # every one of them, which is why an obviously old server came back with 0 findings.
            report = gmp.get_report(report_id, filter_string="apply_overrides=0 min_qod=30 rows=-1 first=1",
                                    details=True, ignore_pagination=True)
            ctx.artifact("openvas-report-id.txt").write_text(report_id)
            # Read results robustly: GMP nests <report><report><results>, but the exact nesting varies by
            # version/transform. Try the strict path, then fall back to any <result> anywhere — if the
            # fallback finds results the strict path missed, that was a read-back bug, and we log it.
            results = report.xpath("report/report/results/result")
            any_results = report.xpath(".//results/result") or report.xpath(".//result")
            if not results and any_results:
                ctx.log(f"openvas: read-back path missed {len(any_results)} result(s); using fallback xpath")
                results = any_results
            if status != "Done":
                ctx.log(f"openvas: task ended with status {status!r}; using partial results")
            # Diagnostics so a silent 0 is never a mystery: report whether the host responded and the
            # feed's state, to tell apart "unreachable host", "feed not synced" and "genuinely clean".
            hosts_alive = (report.xpath("report/report/hosts/count/text()")
                           or report.xpath(".//hosts/count/text()") or ["?"])[0]
            # Feed status via get_feeds (lightweight and reliable, unlike counting ~90k NVTs).
            feed_state = "?"
            try:
                feeds = gmp.get_feeds()
                nvt_feed = feeds.xpath(".//feed[type='NVT']") or feeds.xpath(".//feed[type='nvt']")
                if nvt_feed:
                    if nvt_feed[0].xpath(".//currently_syncing"):
                        feed_state = "syncing (not ready)"
                    else:
                        feed_state = (nvt_feed[0].findtext("version") or "present")
            except Exception:  # noqa: BLE001 - diagnostics must never fail the scan
                feed_state = "?"
            reached = str(hosts_alive) not in ("0", "?")
            # Show the address actually handed to the scanner (ctx.host, or the IP we resolved it to) so a
            # stale worker image — one built before host resolution — is obvious: it will show no "->IP".
            tgt = f"{ctx.host}" + (f"->{scan_host}" if scan_host != ctx.host else " (not resolved to IP)")
            from ..version import build_tag
            note = (f"build {build_tag()}; feed: {feed_state}, target: {tgt}, "
                    f"reached: {'yes' if reached else 'no'}, raw results: {len(results)}")
            ctx.notes["openvas"] = note
            ctx.log(f"openvas: {note}")
            # A scan that never reached the target, or ran with no feed, has NOT cleared the host — it is
            # incomplete, not 'ok with 0 findings'. Fail it so the report's incomplete banner appears.
            if not results and (not reached or feed_state in ("?", "syncing (not ready)") or str(feed_state).startswith("syncing")):
                raise RuntimeError(
                    f"OpenVAS did not assess the target ({note}). The Greenbone scanner (separate container "
                    f"network) could not reach {scan_host!r}, or its feed is not synced. Put the scanner on "
                    "VulnScan's network — re-run 'bash scripts/openvas.sh up' (it now auto-connects the "
                    "scanner to the 'vulnscan' network) — and confirm Feed Status is current.")
            return parse_openvas_results(results)
