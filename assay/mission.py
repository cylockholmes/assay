"""`assay mission <url>` (or `python -m assay.mission`) - SRT-style mission run and evidence bundle.

Runs a normal `assay scan` of one URL, then adds what a mission report needs
and the scan does not produce on its own:

  * spider-report.{json,txt}   crawl of the target (katana, else native)
  * subdomains.txt             only written when something is found
  * associated domains         other base domains tied to the target's IP
                               (reverse DNS + TLS certificate SANs), probed by
                               connecting to the in-scope IP with a Host header
  * screens/                   headless-Chromium screenshots (main URL and each
                               associated base domain's landing page)
  * conclusion.md              PASS/FAIL with reasons, methods and artifacts
  * mission-<codename>.zip     everything above plus report.html/activity.log

Verdict: PASS unless something is a possible finding or liability. Any CHASE
or LOOK finding, a takeover or unregistered-domain finding, an exposed origin,
an exposed AI/ML service, or an unexplained scan gap fails the mission.

Scope: associated domains are never resolved through public DNS for probing;
traffic goes to the IP already in scope. Authorized testing only.

Every external command goes through assay.tools.run, so it is bridged into
WSL where needed and recorded in the journal and tool-run ledger.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import sqlite3
import ssl
import sys
import urllib.error
import urllib.request
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from assay import tools
from assay.domains import registrable

UA = "assay-mission/1.0"
MUTED = ("reported", "duplicate", "false-positive", "ignored")
CHROME_BINS = ("chromium", "chromium-browser", "google-chrome", "chrome")

# Matched on the finding's module name, not its prose, so a title that merely
# mentions "account takeover" cannot fail a mission.
FAIL_MODULES = {
    "takeover": "possible subdomain takeover",
    "web_domains": "referenced domain is unregistered (takeover)",
    "ai_surface": "exposed AI/ML service",
}
# Exact phrases for findings whose module is not one of the above.
FAIL_PHRASES = (
    ("subdomain takeover", "possible subdomain takeover"),
    ("exposed origin", "origin reachable behind CDN/WAF"),
    ("unauthenticated ai", "unauthenticated AI/ML service"),
)


# --------------------------------------------------------------------------
# Verdict (pure, offline-testable)
# --------------------------------------------------------------------------


@dataclass
class Verdict:
    result: str = "PASS"
    reasons: list[str] = field(default_factory=list)
    full_findings: list[dict] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.result == "PASS"


def decide(findings: Iterable[dict], inventory_hosts: int, web_endpoints: int,
           scan_error: str = "") -> Verdict:
    """findings: dicts with title/triage/status/severity/confidence/module/tags."""
    v = Verdict()
    seen: set[str] = set()

    def fail(reason: str) -> None:
        v.result = "FAIL"
        if reason not in seen:
            seen.add(reason)
            v.reasons.append(reason)

    for f in findings:
        if (f.get("status") or "new") in MUTED:
            continue
        title = f.get("title", "")
        module = (f.get("module") or "").lower()
        low_title = title.lower()
        triage = f.get("triage", "NOTE")
        flagged = False
        if module in FAIL_MODULES:
            fail("%s: %s" % (FAIL_MODULES[module], title))
            flagged = True
        else:
            for phrase, why in FAIL_PHRASES:
                if phrase in low_title:
                    fail("%s: %s" % (why, title))
                    flagged = True
                    break
        if triage in ("CHASE", "LOOK"):
            fail("%s finding (%s, %s): %s" % (
                triage, f.get("severity", "?"), f.get("confidence", "?"), title))
            flagged = True
        if flagged:
            v.full_findings.append(f)
    if scan_error:
        fail("scan did not complete cleanly: %s" % scan_error)
    if inventory_hosts == 0 and web_endpoints == 0:
        fail("scan gap: no hosts or web endpoints were reached, so a clean "
             "result cannot be trusted")
    return v


# --------------------------------------------------------------------------
# DB access
# --------------------------------------------------------------------------


def load_db(db_path: Path) -> dict:
    out = {"findings": [], "hosts": [], "web": []}
    if not db_path.exists():
        return out
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        for r in con.execute("SELECT * FROM findings ORDER BY score DESC"):
            d = dict(r)
            for k in ("tags", "refs", "evidence"):
                try:
                    d[k] = json.loads(d.get(k) or "[]")
                except ValueError:
                    d[k] = []
            out["findings"].append(d)
        for r in con.execute("SELECT host, ip, data FROM hosts"):
            try:
                data = json.loads(r["data"] or "{}")
            except ValueError:
                data = {}
            out["hosts"].append({"host": r["host"], "ip": r["ip"], "data": data})
        for r in con.execute("SELECT url, host, port, status, title FROM web"):
            out["web"].append(dict(r))
    except sqlite3.DatabaseError:
        pass
    finally:
        con.close()
    return out


def open_ports(hosts: list[dict]) -> list[int]:
    ports: set[int] = set()
    for h in hosts:
        for p in (h.get("data") or {}).get("ports", []) or []:
            try:
                if isinstance(p, dict):
                    if p.get("state", "open") == "open" and p.get("proto", "tcp") == "tcp":
                        ports.add(int(p["port"]))
                else:
                    ports.add(int(p))
            except (KeyError, TypeError, ValueError):
                continue
    return sorted(ports)


# --------------------------------------------------------------------------
# Spider
# --------------------------------------------------------------------------


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for k in ("href", "src", "action"):
            if a.get(k):
                self.urls.append(a[k])


def _fetch(url: str, timeout: float = 10.0, host: str = "", ip: str = ""):
    """GET; returns (status, content_type, body). With ip/host, connects to ip."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    target, headers = url, {"User-Agent": UA}
    if ip and host:
        parts = urlsplit(url)
        target = url.replace(parts.netloc, ip + (":%d" % parts.port if parts.port else ""), 1)
        headers["Host"] = host
    req = urllib.request.Request(target, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read(400000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", "") if e.headers else "", ""
    except Exception:
        return 0, "", ""


def native_spider(start: str, max_pages: int = 150, max_depth: int = 3) -> list[dict]:
    host = urlsplit(start).hostname
    seen, rows, queue = {start}, [], [(start, 0, "seed")]
    while queue and len(rows) < max_pages:
        url, depth, src = queue.pop(0)
        status, ctype, body = _fetch(url)
        rows.append({"url": url, "status": status, "source": src, "depth": depth})
        if depth >= max_depth or "html" not in ctype.lower():
            continue
        p = _Links()
        try:
            p.feed(body)
        except Exception:
            continue
        for raw in p.urls:
            nxt = urljoin(url, raw.split("#")[0])
            u = urlsplit(nxt)
            if u.scheme in ("http", "https") and u.hostname == host and nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, depth + 1, url))
    return rows


def katana_spider(start: str, timeout: int = 180) -> list[dict]:
    if not tools.have("katana"):
        return []
    p = tools.run(["katana", "-u", start, "-silent", "-jc", "-d", "3", "-fs", "fqdn"],
                  timeout=timeout)
    urls = sorted({ln.strip() for ln in (p.out or "").splitlines() if ln.startswith("http")})
    return [{"url": u, "status": None, "source": "katana", "depth": None} for u in urls]


def write_spider(rows: list[dict], out: Path, tool: str) -> None:
    (out / "spider-report.json").write_text(json.dumps({"tool": tool, "count": len(rows), "urls": rows}, indent=2))
    lines = ["# spider (%s): %d URLs" % (tool, len(rows))]
    lines += ["%s\t%s\t%s" % (r["status"] if r["status"] is not None else "-", r["url"], r["source"]) for r in rows]
    (out / "spider-report.txt").write_text("\n".join(lines) + "\n")


# --------------------------------------------------------------------------
# Subdomains
# --------------------------------------------------------------------------

_HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def clean_names(names: Iterable[str], apex: str) -> list[str]:
    out = set()
    for n in names:
        n = n.strip().lower().lstrip("*.").rstrip(".")
        if _HOST.match(n) and (n == apex or n.endswith("." + apex)):
            out.add(n)
    return sorted(out)


def enum_subdomains(apex: str, extra: Iterable[str] = ()) -> list[str]:
    found: list[str] = list(extra)
    if tools.have("subfinder"):
        p = tools.run(["subfinder", "-d", apex, "-silent"], timeout=180)
        found += (p.out or "").splitlines()
    status, _, body = _fetch("https://crt.sh/?q=%25." + apex + "&output=json", timeout=25)
    if status == 200:
        try:
            for row in json.loads(body):
                found += str(row.get("name_value", "")).splitlines()
        except ValueError:
            pass
    return clean_names(found, apex)


def resolve(name: str) -> str:
    try:
        return socket.gethostbyname(name)
    except OSError:
        return ""


def write_subdomains(names: list[str], out: Path) -> bool:
    if not names:
        return False
    lines = ["%s\t%s" % (n, resolve(n) or "unresolved") for n in names]
    (out / "subdomains.txt").write_text("\n".join(lines) + "\n")
    return True


# --------------------------------------------------------------------------
# Associated base domains (same IP)
# --------------------------------------------------------------------------


def cert_names(ip: str, port: int, timeout: float = 6.0) -> list[str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=ip) as t:
                der = t.getpeercert(binary_form=True)
    except Exception:
        return []
    return names_from_der(der)


def names_from_der(der: bytes | None) -> list[str]:
    if not der:
        return []
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        names = []
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            names += san.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
        for a in cert.subject:
            if a.oid.dotted_string == "2.5.4.3":
                names.append(str(a.value))
        return names
    except Exception:
        return []


def other_base_domains(candidates: Iterable[str], own_apex: str) -> dict[str, list[str]]:
    """Group candidate names by registrable domain, excluding the target's."""
    groups: dict[str, set[str]] = {}
    for n in candidates:
        n = (n or "").strip().lower().lstrip("*.").rstrip(".")
        base = registrable(n)
        if base and base != own_apex:
            groups.setdefault(base, set()).add(n)
    return {k: sorted(v) for k, v in sorted(groups.items())}


def discover_associated(ip: str, own_apex: str, ports: list[int]) -> tuple[dict, list[str]]:
    methods, cands = [], []
    try:
        rev = socket.gethostbyaddr(ip)
        cands += [rev[0]] + list(rev[1])
        methods.append("reverse DNS (PTR) of %s -> %s" % (ip, rev[0]))
    except OSError:
        methods.append("reverse DNS (PTR) of %s -> no record" % ip)
    for p in ports or [443]:
        names = cert_names(ip, p)
        methods.append("TLS certificate names on %s:%d -> %d name(s)" % (ip, p, len(names)))
        cands += names
    return other_base_domains(cands, own_apex), methods


def probe_associated(ip: str, domain: str, ports: list[int]) -> list[dict]:
    """Host-header requests to the in-scope IP. Never resolves `domain` itself."""
    rows = []
    for p in ports:
        for scheme in (("https",) if p in (443, 8443) else ("http", "https")):
            status, _, body = _fetch("%s://%s:%d/" % (scheme, domain, p), timeout=8,
                                     host=domain, ip=ip)
            if status:
                m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                rows.append({"domain": domain, "scheme": scheme, "port": p, "status": status,
                             "title": (m.group(1).strip()[:100] if m else "")})
                break
    return rows


# --------------------------------------------------------------------------
# Screenshots
# --------------------------------------------------------------------------


def chrome_bin() -> str:
    for b in CHROME_BINS:
        p = shutil.which(b)
        if p:
            return p
    return ""


def screenshot(url: str, dest: Path, resolve_to: tuple[str, str] | None = None,
               timeout: int = 45) -> bool:
    """Headless Chromium. resolve_to=(host, ip) pins the name to the in-scope IP."""
    exe = chrome_bin()
    if not exe:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    argv = [exe, "--headless", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
            "--ignore-certificate-errors", "--window-size=1366,768",
            "--screenshot=%s" % dest]
    if resolve_to:
        argv.append("--host-resolver-rules=MAP %s %s" % resolve_to)
    argv.append(url)
    tools.run(argv, timeout=timeout)
    return dest.exists() and dest.stat().st_size > 0


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60] or "x"


# --------------------------------------------------------------------------
# Conclusion + bundle
# --------------------------------------------------------------------------


def write_conclusion(path: Path, target: str, verdict: Verdict, ip: str,
                     assoc: dict, assoc_probes: list[dict], methods: list[str],
                     artifacts: list[str], notes: list[str]) -> None:
    L = ["# Mission conclusion", "", "**Target:** %s" % target, "**IP:** %s" % (ip or "unresolved"),
         "**Result:** %s" % verdict.result, ""]
    if verdict.passed:
        L += ["No possible finding or liability was returned by the scan or the additional "
              "checks below. Mission passes.", ""]
    else:
        L += ["## Reasons this mission fails", ""] + ["- %s" % r for r in verdict.reasons] + [""]
        if verdict.full_findings:
            L += ["Full findings to submit to the Vuln queue:", ""]
            for f in verdict.full_findings:
                L.append("- [%s] %s (%s, %s)" % (f.get("triage"), f.get("title"),
                                                  f.get("severity"), f.get("confidence")))
            L.append("")
    L += ["## Associated base domains", ""]
    if assoc:
        for base, names in assoc.items():
            L.append("- %s (seen as: %s)" % (base, ", ".join(names[:8])))
        L.append("")
        for r in assoc_probes:
            L.append("- %s %s:%d -> HTTP %s %s" % (r["domain"], r["scheme"], r["port"],
                                                   r["status"], r["title"]))
    else:
        L.append("None found.")
    L += ["", "## Testing methods", ""] + ["- %s" % m for m in methods]
    L += ["", "## Artifacts", ""] + ["- %s" % a for a in artifacts]
    if notes:
        L += ["", "## Notes", ""] + ["- %s" % n for n in notes]
    path.write_text("\n".join(L) + "\n")


def bundle(folder: Path, dest: Path) -> list[str]:
    include = ["report.html", "activity.log", "replay.sh", "spider-report.json",
               "spider-report.txt", "subdomains.txt", "conclusion.md", "associated-domains.json"]
    added = []
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for name in include:
            p = folder / name
            if p.exists():
                z.write(p, name)
                added.append(name)
        for sub in ("screens", "raw"):
            for p in sorted((folder / sub).glob("*")) if (folder / sub).is_dir() else []:
                if p.is_file():
                    z.write(p, "%s/%s" % (sub, p.name))
                    added.append("%s/%s" % (sub, p.name))
    return added


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------


def run_scan(url: str, out: Path, codename: str, profile: str, extra: list[str]) -> str:
    argv = [sys.executable, "-m", "assay", "scan", url, "-n", codename, "--out", str(out),
            "--profile", profile, "--no-open"] + extra
    print("[mission] " + " ".join(argv))
    p = tools.run(argv, timeout=6 * 3600)
    if p.timed_out:
        return "assay scan timed out"
    return "" if p.ok else "assay scan exited with code %d" % p.rc


def mission(url: str, out: Path, codename: str = "", profile: str = "quick",
            screens: bool = True, extra_scan_args: list[str] | None = None,
            skip_scan: bool = False) -> Verdict:
    if "://" not in url:
        url = "https://" + url
    u = urlsplit(url)
    host = u.hostname or ""
    codename = codename or slug(host)
    folder = out / codename
    folder.mkdir(parents=True, exist_ok=True)
    methods = ["assay scan %s (profile %s): ports, services, web checks, nuclei, CVE lookup" % (url, profile)]
    notes: list[str] = []

    err = "" if skip_scan else run_scan(url, out, codename, profile, extra_scan_args or [])
    db = load_db(folder / "assay.db")

    # spider
    rows = katana_spider(url)
    tool = "katana"
    if not rows:
        rows, tool = native_spider(url), "native"
    write_spider(rows, folder, tool)
    methods.append("spider with %s: %d URLs" % (tool, len(rows)))

    # subdomains
    apex = registrable(host)
    names = enum_subdomains(apex, [h["host"] for h in db["hosts"]]) if apex else []
    methods.append("subdomain enumeration (subfinder if installed, crt.sh, scan hosts): %d found" % len(names))
    write_subdomains(names, folder)

    # associated domains
    ip = next((h["ip"] for h in db["hosts"] if h["host"] == host and h.get("ip")), "") or resolve(host)
    ports = open_ports(db["hosts"]) or [u.port or (443 if u.scheme == "https" else 80)]
    assoc, assoc_probes = {}, []
    if ip:
        assoc, m = discover_associated(ip, apex, ports)
        methods += m
        for base, hostnames in assoc.items():
            assoc_probes += probe_associated(ip, hostnames[0], ports)
        methods.append("Host-header probing of the in-scope IP on ports %s for %d associated base domain(s)"
                       % (",".join(map(str, ports)), len(assoc)))
    else:
        notes.append("target did not resolve; associated-domain discovery skipped")
    (folder / "associated-domains.json").write_text(json.dumps(
        {"ip": ip, "domains": assoc, "probes": assoc_probes}, indent=2))

    # screenshots
    if screens:
        if not chrome_bin():
            notes.append("no headless Chromium found (install chromium); screenshots skipped")
        else:
            ok = screenshot(url, folder / "screens" / ("main-%s.png" % slug(host)))
            methods.append("screenshot of %s: %s" % (url, "ok" if ok else "failed"))
            for r in assoc_probes:
                dest = folder / "screens" / ("assoc-%s.png" % slug(r["domain"]))
                ok = screenshot("%s://%s:%d/" % (r["scheme"], r["domain"], r["port"]), dest,
                                resolve_to=(r["domain"], ip))
                methods.append("screenshot of associated domain %s: %s" % (r["domain"], "ok" if ok else "failed"))

    v = decide(db["findings"], len(db["hosts"]), len(db["web"]), err)
    artifacts = [n for n in ("report.html", "spider-report.txt", "spider-report.json",
                             "subdomains.txt", "activity.log") if (folder / n).exists()]
    artifacts += ["screens/" + p.name for p in sorted((folder / "screens").glob("*"))] \
        if (folder / "screens").is_dir() else []
    write_conclusion(folder / "conclusion.md", url, v, ip, assoc, assoc_probes,
                     methods, artifacts, notes)
    added = bundle(folder, out / ("mission-%s.zip" % codename))
    print("[mission] %s - bundle: %s (%d files)" % (v.result, out / ("mission-%s.zip" % codename), len(added)))
    return v


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="assay mission", description=__doc__.split("\n")[0])
    ap.add_argument("url")
    ap.add_argument("--out", default="./assay-out")
    ap.add_argument("-n", "--name", default="")
    ap.add_argument("--profile", default="quick", choices=("quick", "standard", "deep"))
    ap.add_argument("--no-screens", action="store_true")
    ap.add_argument("--skip-scan", action="store_true", help="reuse an existing assay.db")
    ap.add_argument("--scan-arg", action="append", default=[], help="extra arg passed to `assay scan`")
    a = ap.parse_args(argv)
    v = mission(a.url, Path(a.out), a.name, a.profile, not a.no_screens, a.scan_arg, a.skip_scan)
    return 0 if v.passed else 2


if __name__ == "__main__":
    sys.exit(main())
