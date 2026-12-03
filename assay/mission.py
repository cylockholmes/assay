"""`assay mission <same arguments as assay scan>` - mission run and evidence bundle.

Takes exactly what `assay scan` takes (hosts, URLs, a target file, a Burp scope
export, and every scan flag) and runs the mission in its own order:

  1. reachability of each in-scope origin (curl -skI)
  2. spider (katana pinned to the origin, else native) -> spider-report.*
  3. vulnerability scan: `assay scan` in this terminal, seeded with the
     spider's URLs -> report.html, scanner-report.*
  4. other base domains on the target IP, any open web port (port sweep,
     PTR, TLS names, Host-header requests to the in-scope IP)
  5. landing-page screenshots (target + each other base domain)
  6. subdomain enumeration -> subdomains.txt when something is found
  then mission-writeup.{md,html} in the standard mission template, numbered
  screenshots that show each command and its output, and
  mission-<codename>.zip with everything.

Mission-only flags: --no-screens, --skip-scan (reuse an existing assay.db).
Everything else is passed to `assay scan` unchanged.

Verdict: PASS unless something is a possible finding or liability. Any CHASE
or LOOK finding, a takeover or unregistered-domain finding, an exposed origin,
an exposed AI/ML service, or an unexplained scan gap fails the mission.

Scope: associated domains are never resolved through public DNS for probing;
traffic goes to the IP already in scope. Authorized testing only.

External commands go through assay.tools.run, so they are bridged into WSL
where needed and recorded in the journal and tool-run ledger.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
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
CAP = 10          # most origins / IPs / apexes a mission will work through
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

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
           scan_error: str = "", gaps: Iterable[str] = ()) -> Verdict:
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
    for g in gaps:
        fail("scan gap: %s" % g)
    if inventory_hosts == 0 and web_endpoints == 0:
        fail("scan gap: no hosts or web endpoints were reached, so a clean "
             "result cannot be trusted")
    return v


# --------------------------------------------------------------------------
# DB access
# --------------------------------------------------------------------------


def load_db(db_path: Path) -> dict:
    out = {"findings": [], "hosts": [], "web": [], "run_targets": []}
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
    try:
        row = con.execute("SELECT targets FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        if row and row["targets"]:
            out["run_targets"] = [str(t) for t in json.loads(row["targets"])]
    except (sqlite3.DatabaseError, ValueError, TypeError):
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


def plan(db: dict) -> dict:
    """What the mission-only steps should work on, derived from the scan's own DB
    so it is correct for a file, a Burp scope export or an inline list alike."""
    origins: list[str] = []

    def add_origin(u: str) -> None:
        p = urlsplit(u)
        if p.scheme in ("http", "https") and p.hostname:
            default = 443 if p.scheme == "https" else 80
            port = ":%d" % p.port if p.port and p.port != default else ""
            host = "[%s]" % p.hostname if ":" in p.hostname else p.hostname
            o = "%s://%s%s/" % (p.scheme, host, port)
            if o not in origins:
                origins.append(o)

    for w in db["web"]:
        add_origin(w.get("url") or "")
    if not origins:
        for t in db["run_targets"]:
            if "://" in t:
                add_origin(t)
            elif not _IPV4.match(t) and "/" not in t and not t.startswith("*"):
                add_origin("https://" + t)
    hosts = [h["host"] for h in db["hosts"]] + [
        urlsplit(t).hostname or "" if "://" in t else t.lstrip("*.") for t in db["run_targets"]]
    apexes: list[str] = []
    for h in hosts:
        a = registrable(h)
        if a and a not in apexes:
            apexes.append(a)
    ips: dict[str, list[int]] = {}
    for h in db["hosts"]:
        if h.get("ip"):
            ips.setdefault(h["ip"], [])
            ips[h["ip"]] = sorted(set(ips[h["ip"]]) | set(open_ports([h])))
    # The hosts table is only filled by the port-scan stages; a URL target or
    # a web-only run leaves it empty, which silently skipped the whole
    # associated-domain step. Resolve the in-scope web hosts instead.
    web_ports: dict[str, set[int]] = {}
    for w in db["web"]:
        p = urlsplit(w.get("url") or "")
        if p.hostname:
            web_ports.setdefault(p.hostname, set()).add(
                p.port or (443 if p.scheme == "https" else 80))
    for o in origins:
        p = urlsplit(o)
        if p.hostname:
            web_ports.setdefault(p.hostname, set()).add(
                p.port or (443 if p.scheme == "https" else 80))
    for hostname, ports in web_ports.items():
        ip = hostname if _IPV4.match(hostname) else ""
        if not ip:
            known = [h.get("ip") for h in db["hosts"] if h.get("host") == hostname and h.get("ip")]
            ip = known[0] if known else (resolve(hostname) if not ips else "")
        if ip:
            ips[ip] = sorted(set(ips.get(ip, [])) | ports)
    return {"origins": origins[:CAP], "apexes": apexes[:CAP],
            "ips": dict(list(ips.items())[:CAP]), "all_apexes": set(apexes)}


# --------------------------------------------------------------------------
# Scope the mission-only steps inherit from the scan's own arguments
# --------------------------------------------------------------------------


@dataclass
class ScanScope:
    """What the scan was allowed to touch, rebuilt from the same arguments.

    The mission's own crawl and screenshots used to ignore the scan's
    scope, avoid list, headers and proxy entirely."""

    scope: object = None                   # assay.config.Scope
    avoid_rx: object = None                # compiled avoid regex or None
    headers: dict = field(default_factory=dict)
    tune: dict = field(default_factory=lambda: {"concurrency": 10, "rate": 30})
    targets: list = field(default_factory=list)   # what the scan will scan

    def allows(self, host: str) -> bool:
        if not host:
            return False
        return True if self.scope is None else bool(self.scope.allows(host))

    def avoids(self, url: str) -> bool:
        if self.avoid_rx is None:
            return False
        parts = urlsplit(url)
        return bool(self.avoid_rx.search(((parts.path or "/") + (
            "?" + parts.query if parts.query else "")).lower()))

    @property
    def katana_avoid(self) -> str | None:
        if self.avoid_rx is None:
            return None
        return r"(?i)^[a-z][a-z0-9+.-]*://[^/?#]*[/?].*(?:%s)" % self.avoid_rx.pattern


def scan_scope(scan_args: list[str], run_targets: list[str] | None = None) -> ScanScope:
    """Rebuild the scan's Config without its questions; on any failure fall
    back to a scope made of the run's own targets (never permissive)."""
    import contextlib
    import io

    from assay.config import Scope
    try:
        from assay import cli
        args = cli.build_parser().parse_args(["scan"] + list(scan_args))
        args.quiet = True
        args.no_prompt = True
        with contextlib.redirect_stdout(io.StringIO()):
            cfg = cli.make_config(args)
        tune = {"concurrency": min(cfg.concurrency or 10, 10), "rate": cfg.rate or 30}
        if cfg.proxy and not tools.PROXY:
            tools.PROXY = cfg.proxy
        return ScanScope(cfg.scope, cfg.avoid_regex(), cfg.tool_headers(), tune,
                         list(cfg.targets))
    except (SystemExit, Exception):  # noqa: BLE001
        pass
    from assay import targets as tload
    try:
        parsed = tload.parse("\n".join(run_targets or []))
        allow, deny = tload.as_scope(parsed)
        sc = Scope(allow=allow, deny=deny)
        return ScanScope(None if sc.permissive else sc, targets=list(parsed.targets))
    except Exception:  # noqa: BLE001
        return ScanScope()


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


def native_spider(start: str, max_pages: int = 150, max_depth: int = 3,
                  allow=None, avoid=None) -> list[dict]:
    """Same-host link walk. `allow(host)` and `avoid(url)` are the engagement's
    scope check and avoid list; a URL either rejects is never requested."""
    host = urlsplit(start).hostname
    if allow is not None and not allow(host or ""):
        return []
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
            if (u.scheme in ("http", "https") and tools.url_in_origins(nxt, [start])
                    and nxt not in seen
                    and not (avoid is not None and avoid(nxt))):
                seen.add(nxt)
                queue.append((nxt, depth + 1, url))
    return rows


def katana_spider(start: str, timeout: int = 180, ctx: ScanScope | None = None) -> list[dict]:
    """katana held to the start URL's own host: -fs fqdn, an anchored -cs
    regex, the scan's avoid list, headers and proxy, and a host filter on
    what comes back. The old call here (-jc, no -cs, no avoid list, no
    filter) is what crawled far outside the target."""
    if not tools.have("katana"):
        return []
    ctx = ctx or ScanScope()
    host = urlsplit(start).hostname or ""
    if not host or not ctx.allows(host):
        return []
    objs = tools.katana_crawl([start], depth=3, tune=ctx.tune, max_urls=2000,
                              timeout=float(timeout), headers=ctx.headers,
                              avoid=ctx.katana_avoid, scope_hosts=[host],
                              allow_host=ctx.allows, same_origin=True)
    rows, seen = [], set()
    for o in objs:
        u = (o.get("request") or {}).get("endpoint") or o.get("endpoint") or ""
        if not u or u in seen or not tools.url_in_origins(u, [start]):
            continue
        seen.add(u)
        rows.append({"url": u, "status": (o.get("response") or {}).get("status_code"),
                     "source": (o.get("request") or {}).get("source") or "katana",
                     "depth": (o.get("request") or {}).get("depth")})
    return rows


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


def enum_subdomains(apex: str, extra: Iterable[str] = (), subfinder: bool = True) -> list[str]:
    found: list[str] = list(extra)
    if subfinder and tools.have("subfinder"):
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


def other_base_domains(candidates: Iterable[str], own_apex) -> dict[str, list[str]]:
    """Group candidate names by registrable domain, excluding the target's own
    (own_apex is one domain or a collection of them)."""
    own = {own_apex} if isinstance(own_apex, str) else set(own_apex)
    groups: dict[str, set[str]] = {}
    for n in candidates:
        n = (n or "").strip().lower().lstrip("*.").rstrip(".")
        base = registrable(n)
        if base and base not in own:
            groups.setdefault(base, set()).add(n)
    return {k: sorted(v) for k, v in sorted(groups.items())}


def discover_associated(ip: str, own_apex, ports: list[int]) -> tuple[dict, list[str]]:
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
                             "title": (m.group(1).strip()[:100] if m else ""), "ip": ip})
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


def resolver_rules(url: str, resolve_to: tuple[str, str] | None = None) -> str:
    """Chromium --host-resolver-rules that keep a screenshot on the target.

    A landing page pulls fonts, analytics and CDN scripts from third-party
    hosts; those would be requests the scope never allowed. Every name but
    the page's own host fails to resolve, and with resolve_to=(host, ip) the
    page's host is pinned to the in-scope IP instead of public DNS."""
    host = urlsplit(url).hostname or ""
    if resolve_to:
        return "MAP %s %s, MAP * ~NOTFOUND" % resolve_to
    if not host or _IPV4.match(host):
        return "MAP * ~NOTFOUND"
    return "MAP * ~NOTFOUND, EXCLUDE %s" % host


def screenshot(url: str, dest: Path, resolve_to: tuple[str, str] | None = None,
               timeout: int = 45, height: int = 768) -> bool:
    """Headless Chromium, held to the page's own host (see resolver_rules)."""
    exe = chrome_bin()
    if not exe:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    argv = [exe, "--headless", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
            "--ignore-certificate-errors", "--window-size=1366,%d" % height,
            "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--disable-background-networking", "--disable-component-update",
            "--disable-sync", "--metrics-recording-only", "--no-pings",
            "--virtual-time-budget=8000",
            "--screenshot=%s" % dest]
    if url.startswith("file:"):
        # Local evidence pages may embed a landing-page PNG by file URL.
        argv.append("--allow-file-access-from-files")
    else:
        # No --proxy-server even when the scan used Burp: name resolution
        # then happens at the proxy and these rules would no longer hold.
        argv.append("--host-resolver-rules=%s" % resolver_rules(url, resolve_to))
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
    include = ["mission-writeup.html", "mission-writeup.md", "conclusion.md",
               "report.html", "spider-report.json", "spider-report.txt",
               "scanner-report.json", "scanner-report.txt", "subdomains.txt",
               "associated-domains.json", "vuln-queue.md", "activity.log", "replay.sh"]
    added = []
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for name in include:
            p = folder / name
            if p.exists():
                z.write(p, name)
                added.append(name)
        for sub in ("screens", "evidence", "raw"):
            for p in sorted((folder / sub).glob("*")) if (folder / sub).is_dir() else []:
                if p.is_file():
                    z.write(p, "%s/%s" % (sub, p.name))
                    added.append("%s/%s" % (sub, p.name))
    return added


# --------------------------------------------------------------------------
# Arguments, scan, orchestration
# --------------------------------------------------------------------------


def split_args(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    """Mission's own flags are removed; everything else is `assay scan`'s.

    --out and -n/--name are read here (the mission needs to find the output
    folder) and re-added to the scan arguments."""
    ap = argparse.ArgumentParser(prog="assay mission", add_help=False, allow_abbrev=False)
    ap.add_argument("--no-screens", action="store_true")
    ap.add_argument("--skip-scan", action="store_true")
    ap.add_argument("--mission", action="store_true")   # `assay scan --mission ...`
    ap.add_argument("-o", "--out", default="assay-out")
    ap.add_argument("-n", "--name", "--codename", dest="name", default="")
    ns, rest = ap.parse_known_args(argv)
    scan_args = list(rest) + ["--out", ns.out]
    if ns.name:
        scan_args += ["-n", ns.name]
    return ns, scan_args


def ask_codename(scan_args: list[str]) -> str:
    """Ask for the engagement codename before anything runs, as `assay scan`
    does. The mission's reachability check and spider come before the scan, so
    leaving the question to the scan would hold it back until they finish.

    Returns "" with no terminal, or with --quiet, which keeps the scan's own
    target-derived folder name."""
    if any(a in ("-q", "--quiet") for a in scan_args):
        return ""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return ""
    from assay import cli
    from assay.config import Config
    targets = scan_scope(scan_args).targets
    # Enter keeps the target-derived name; it is passed on as -n so the scan,
    # run later without questions, lands in the same folder.
    return cli._ask_codename(targets) or Config.slug_for(targets)


# The start-menu answers that become `assay scan` flags, so the scan run
# later in the mission takes them as given instead of asking again.
_ANSWER_FLAGS = (
    ("profile", "--profile"), ("sweep_batches", "--sweep-batches"),
    ("ai_backend", "--ai-backend"), ("ai_loop_rounds", "--ai-loop-rounds"),
)
_ANSWER_SWITCHES = (
    ("no_expand", "--no-expand"), ("no_passive", "--no-passive"), ("no_udp", "--no-udp"),
    ("no_deep_ports", "--no-deep-ports"), ("aggressive", "--aggressive"),
    ("ai", "--ai"), ("ai_loop", "--ai-loop"),
)


def answers_to_flags(args: argparse.Namespace) -> list[str]:
    flags: list[str] = []
    for attr, flag in _ANSWER_FLAGS:
        v = getattr(args, attr, None)
        if v is not None and v != "":
            flags += [flag, str(v)]
    for attr, flag in _ANSWER_SWITCHES:
        if getattr(args, attr, False):
            flags.append(flag)
    return flags


def ask_start_menu(ns: argparse.Namespace, scan_args: list[str]) -> list[str]:
    """Ask every question at the start, each with its default shown: the
    mission's own, then the scan's start menu. The answers go to the scan as
    flags with --no-prompt, so nothing is asked once the mission is running.

    With no terminal, --quiet or --no-prompt nothing is asked and the
    defaults apply, as before."""
    if any(a in ("-q", "--quiet", "--no-prompt") for a in scan_args):
        return scan_args
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return scan_args
    from rich.markup import escape

    from assay import cli, wizard
    ask = lambda q: cli.console.input(escape(q))  # noqa: E731
    cli.console.print("\n  [bold]mission options[/bold] [dim](Enter accepts the default)[/dim]")
    if not ns.no_screens and not wizard._yes_no(
            ask, "landing-page screenshots?", True, "needs Chromium"):
        ns.no_screens = True
    try:
        args = cli.build_parser().parse_args(["scan"] + list(scan_args))
    except SystemExit:
        return scan_args            # let the scan itself report the bad flag
    cli._ask_scan_options(args)
    return list(scan_args) + answers_to_flags(args) + ["--no-prompt"]


def find_folder(out: Path, name: str) -> Path | None:
    """The engagement folder the scan wrote: <out>/<name>, or, when the operator
    answered the codename prompt, the most recently updated one."""
    if name:
        p = out / name
        if p.is_dir():
            return p
    if (out / "assay.db").exists():          # --flat writes straight into --out
        return out
    if name:
        return None
    best, newest = None, -1.0
    for p in out.glob("*/assay.db") if out.is_dir() else []:
        m = p.stat().st_mtime
        if m > newest:
            best, newest = p.parent, m
    return best


def run_scan(scan_args: list[str]) -> str:
    """Run `assay scan` in this process and terminal, so its questions, live
    status and report behave exactly as they do for `assay scan`."""
    from assay import cli
    old = sys.argv
    sys.argv = ["assay", "scan"] + scan_args
    print("[mission] assay scan " + " ".join(scan_args))
    try:
        rc = cli.main()
    except SystemExit as e:
        rc = e.code
    finally:
        sys.argv = old
    if rc in (None, 0):
        return ""
    return "assay scan exited with %s" % (rc,)


def load_tool_runs(db_path: Path) -> list[dict]:
    if not db_path.exists():
        return []
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(
            "SELECT stage, tool, argv, rc, state, duration FROM tool_runs ORDER BY id")]
    except sqlite3.DatabaseError:
        return []
    finally:
        con.close()


SCANNERS = ("nuclei",)


def scanner_gaps(runs: list[dict]) -> list[str]:
    """A vulnerability scanner that ran and broke is a mission the spec says
    was not done: nuclei with no templates logs one line and returns no
    findings, which otherwise reads exactly like a clean result."""
    out = []
    for tool in SCANNERS:
        mine = [r for r in runs if r.get("tool") == tool]
        if mine and all((r.get("state") or "") == "broke" for r in mine):
            out.append("vulnerability scanner %s did not run (every %s run broke - "
                       "on Kali: nuclei -update-templates, then re-run)" % (tool, tool))
    return out


def _excerpt(lines: list[str], limit: int = 60) -> str:
    more = len(lines) - limit
    return "\n".join(lines[:limit]) + ("\n... %d more" % more if more > 0 else "")


def _now() -> str:
    import datetime
    return datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")


MISSION_WEB_PORTS = (80, 443, 8080, 8443, 8000, 8008, 8081, 8888, 3000, 5000,
                     7001, 9000, 9090, 9443, 10000, 4443, 8181)


def _sh(argv: list[str]) -> str:
    return shlex.join(str(a) for a in argv)


def run_cmd(argv: list[str], timeout: float = 30, stdin: str = "") -> str:
    """Run a real tool and return what it printed, for the evidence capture."""
    try:
        p = tools.run(argv, timeout=timeout, stdin=stdin)
    except Exception as exc:  # noqa: BLE001 - evidence, never fatal
        return "(could not run: %s)" % type(exc).__name__
    text = (p.out or "").rstrip()
    if p.err and p.err.strip():
        text = (text + "\n" if text else "") + p.err.rstrip()
    if p.timed_out:
        text += "\n(timed out after %ds)" % timeout
    return text or "(no output, exit %s)" % p.rc


def target_origins(targets: Iterable[str]) -> list[str]:
    """Start URLs for the mission's own reachability check: a URL target as
    given, a hostname on both schemes. CIDRs and wildcards are left to the
    scan; an IP gets both schemes like a host."""
    out: list[str] = []

    def add(u: str) -> None:
        p = urlsplit(u)
        if p.scheme in ("http", "https") and p.hostname:
            default = 443 if p.scheme == "https" else 80
            port = ":%d" % p.port if p.port and p.port != default else ""
            o = "%s://%s%s/" % (p.scheme, p.hostname, port)
            if o not in out:
                out.append(o)

    for t in targets:
        t = (t or "").strip()
        if not t or t.startswith("*") or "/" in t.split("://")[-1].rstrip("/") and "://" not in t:
            continue
        if "://" in t:
            add(t)
        else:
            add("https://%s/" % t)
            add("http://%s/" % t)
    return out[:CAP * 2]


def check_reachable(origins: list[str], sc: ScanScope) -> tuple[list[dict], list[tuple[str, str]]]:
    """Step 1: is each in-scope origin answering? curl when installed (its
    own output is the evidence), else the native client."""
    rows, blocks = [], []
    for o in origins:
        host = urlsplit(o).hostname or ""
        if not sc.allows(host):
            continue
        ip = host if _IPV4.match(host) else resolve(host)
        if tools.have("curl"):
            argv = ["curl", "-skI", "--max-time", "10", "-A", UA, o]
            text = run_cmd(argv, timeout=20)
            m = re.search(r"^HTTP/\S+\s+(\d{3})", text, re.M)
            status = int(m.group(1)) if m else 0
            blocks.append((_sh(argv), "\n".join(text.splitlines()[:14])))
        else:
            status, ctype, _ = _fetch(o)
            blocks.append(("GET %s  (assay native HTTP client)" % o,
                           "HTTP %s %s" % (status or "no answer", ctype)))
        rows.append({"origin": o, "host": host, "ip": ip, "status": status,
                     "reachable": bool(status)})
    return rows, blocks


def write_seed_har(urls: list[str], dest: Path) -> Path:
    """The spider's URLs as a minimal HAR, which `assay scan --seed` reads."""
    entries = [{"request": {"method": "GET", "url": u, "headers": []},
                "response": {"status": 200, "content": {"text": ""}}} for u in urls]
    dest.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
    return dest


def port_sweep(ip: str, ports: Iterable[int]) -> tuple[list[int], tuple[str, str]]:
    """Open web ports on the target's own IP (the "any other ports" part of
    the mission): nmap when installed, else a TCP connect sweep."""
    ports = sorted(set(ports))
    if tools.have("nmap"):
        argv = ["nmap", "-Pn", "-n", "--open", "-T4", "-p", ",".join(map(str, ports)), ip]
        text = run_cmd(argv, timeout=180)
        found = sorted({int(m) for m in re.findall(r"^(\d+)/tcp\s+open", text, re.M)})
        return found, (_sh(argv), "\n".join(ln for ln in text.splitlines()
                                            if not ln.startswith("Starting Nmap")))
    found = []
    for p in ports:
        try:
            with socket.create_connection((ip, p), timeout=3):
                found.append(p)
        except OSError:
            continue
    return found, ("TCP connect sweep of %s ports %s  (assay native)" % (ip, ",".join(map(str, ports))),
                   "\n".join("%d/tcp open" % p for p in found) or "no open ports")


def ptr_evidence(ip: str) -> tuple[str, str]:
    if tools.have("dig"):
        argv = ["dig", "+short", "-x", ip]
        return _sh(argv), run_cmd(argv, timeout=15)
    try:
        return "reverse DNS lookup of %s  (python socket)" % ip, socket.gethostbyaddr(ip)[0]
    except OSError:
        return "reverse DNS lookup of %s  (python socket)" % ip, "no PTR record"


def cert_evidence(ip: str, port: int, sni: str) -> tuple[str, str]:
    """TLS names on ip:port, shown as the openssl command that reads them."""
    names = cert_names(ip, port)
    if tools.have("openssl"):
        argv = ["openssl", "s_client", "-connect", "%s:%d" % (ip, port), "-servername", sni,
                "-showcerts"]
        text = run_cmd(argv, timeout=15, stdin="")
        subj = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(("subject=", "issuer="))][:2]
        return (_sh(argv) + "  # + subjectAltName",
                "\n".join(subj + ["DNS names: %s" % (", ".join(names) or "none")]))
    return ("TLS certificate names on %s:%d  (python ssl)" % (ip, port),
            "DNS names: %s" % (", ".join(names) or "none"))


def host_header_probe(ip: str, domain: str, port: int, scheme: str) -> tuple[str, str]:
    if tools.have("curl"):
        argv = ["curl", "-skI", "--max-time", "8", "--resolve", "%s:%d:%s" % (domain, port, ip),
                "%s://%s:%d/" % (scheme, domain, port)]
        return _sh(argv), "\n".join(run_cmd(argv, timeout=15).splitlines()[:10])
    status, ctype, _ = _fetch("%s://%s:%d/" % (scheme, domain, port), timeout=8, host=domain, ip=ip)
    return ("GET %s://%s:%d/ via %s  (assay native)" % (scheme, domain, port, ip),
            "HTTP %s %s" % (status, ctype))


def scope_assets(sc: ScanScope, origins: list[str]) -> list[str]:
    """Assets tested, as the write-up lists them: a whole-domain scope is
    named once (*.example.com), otherwise each URL."""
    assets: list[str] = []
    allow = list(getattr(sc.scope, "allow", []) or [])
    for a in allow:
        if a.startswith("*."):
            assets.append(a)
    covered = {a[2:] for a in assets}
    for o in origins:
        h = urlsplit(o).hostname or ""
        if any(h == c or h.endswith("." + c) for c in covered):
            continue
        assets.append(o)
    return assets or [str(t) for t in sc.targets]


def mission(scan_args: list[str], out: Path, name: str = "", screens: bool = True,
            skip_scan: bool = False) -> Verdict:
    """The mission flow, in the mission's own order:

      1. confirm the in-scope target answers
      2. spider it
      3. vulnerability scan (assay scan, seeded with the spider's URLs)
      4. other base domains on the target IP, on any open web port
      5. landing-page screenshots (target + each other base domain)
      6. subdomain enumeration
      7. verdict + write-up, all read from the scan's own assay.db
    """
    import tempfile

    from assay import writeup as wu
    started = _now()
    can_shoot = screens and bool(chrome_bin())
    notes: list[str] = []
    if screens and not can_shoot:
        notes.append("no headless Chromium found (install chromium); screenshots skipped")
    stage = Path(tempfile.mkdtemp(prefix="assay-mission-"))
    sc = scan_scope(scan_args)

    # 1. reachability ----------------------------------------------------
    print("[mission] 1/6 reachability")
    reach, reach_blocks = check_reachable(target_origins(sc.targets), sc)
    live = [r["origin"] for r in reach if r["reachable"]]

    # 2. spider ----------------------------------------------------------
    print("[mission] 2/6 spider over %d live origin(s)" % len(live))
    rows: list[dict] = []
    tool = "native"
    spider_blocks: list[tuple[str, str]] = []
    for o in live:
        got = katana_spider(o, ctx=sc)
        if got:
            tool = "katana"
            rx = tools.katana_origin_regex([o])
            cmd = "katana -u %s -d 3 -fs fqdn -cs '%s' -mr '%s' -kf all -jsonl" % (o, rx, rx)
        else:
            got = native_spider(o, allow=sc.allows, avoid=sc.avoids)
            cmd = "assay native spider %s (same origin, depth 3, 150 pages)" % o
        spider_blocks.append((cmd, "\n".join(r["url"] for r in got[:40])
                              + ("\n... %d URL(s) total" % len(got) if len(got) > 40 else "")))
        rows += got
    write_spider(rows, stage, tool)
    seed = write_seed_har([r["url"] for r in rows], stage / "spider-seed.har") if rows else None

    # 3. vulnerability scan ---------------------------------------------
    print("[mission] 3/6 vulnerability scan")
    full_args = list(scan_args) + (["--seed", str(seed)] if seed else [])
    err = "" if skip_scan else run_scan(full_args)
    folder = find_folder(out, name)
    if folder is None:
        print("[mission] no engagement folder found under %s - did the scan run?" % out)
        return Verdict(result="FAIL", reasons=["no scan output found under %s" % out])
    for f in stage.iterdir():
        shutil.move(str(f), str(folder / f.name))
    shutil.rmtree(stage, ignore_errors=True)
    codename = folder.name if folder != out else (name or out.name)
    db = load_db(folder / "assay.db")
    runs = load_tool_runs(folder / "assay.db")
    pl = plan(db)
    scanner_files = wu.write_scanner_report(folder, db["findings"], runs)

    # 4. other base domains on the target IP(s), any open web port ------
    print("[mission] 4/6 other base domains on the target IP")
    ips: dict[str, set[int]] = {}
    for r in reach:
        if r["ip"]:
            p = urlsplit(r["origin"])
            ips.setdefault(r["ip"], set()).add(p.port or (443 if p.scheme == "https" else 80))
    for ip, ports in pl["ips"].items():
        ips.setdefault(ip, set()).update(ports)
    ips = dict(list(ips.items())[:CAP])
    own = set(pl["all_apexes"]) | {registrable(r["host"]) for r in reach if registrable(r["host"])}
    assoc: dict[str, list[str]] = {}
    assoc_probes: list[dict] = []
    assoc_blocks: list[tuple[str, str]] = []
    sni = (reach[0]["host"] if reach else "") or ""
    for ip, known in ips.items():
        found_ports, sweep_block = port_sweep(ip, set(MISSION_WEB_PORTS) | known)
        assoc_blocks.append(sweep_block)
        ports = sorted(set(found_ports) | known)
        assoc_blocks.append(ptr_evidence(ip))
        cands: list[str] = []
        try:
            rev = socket.gethostbyaddr(ip)
            cands += [rev[0]] + list(rev[1])
        except OSError:
            pass
        for p in ports:
            names = cert_names(ip, p)
            if names:
                assoc_blocks.append(cert_evidence(ip, p, sni or ip))
            cands += names
        found = other_base_domains(cands, own)
        for base, hostnames in found.items():
            assoc[base] = sorted(set(assoc.get(base, [])) | set(hostnames))
            probes = probe_associated(ip, hostnames[0], ports)
            assoc_probes += probes
            for pr in probes[:3]:
                assoc_blocks.append(host_header_probe(ip, pr["domain"], pr["port"], pr["scheme"]))
    (folder / "associated-domains.json").write_text(json.dumps(
        {"ips": {k: sorted(v) for k, v in ips.items()}, "domains": assoc,
         "probes": assoc_probes}, indent=2))

    # 6 (run before screenshots so all network steps finish first) -------
    print("[mission] 6/6 subdomain enumeration")
    apexes = sorted(own)[:CAP]
    names: list[str] = []
    sub_blocks: list[tuple[str, str]] = []
    for apex in apexes:
        got: list[str] = []
        if tools.have("subfinder"):
            argv = ["subfinder", "-d", apex, "-silent"]
            text = run_cmd(argv, timeout=180)
            got += text.splitlines()
            sub_blocks.append((_sh(argv), text))
        crt = enum_subdomains(apex, [h["host"] for h in db["hosts"]], subfinder=False)
        sub_blocks.append(("curl -s 'https://crt.sh/?q=%%.%s&output=json'" % apex,
                           "%d name(s) under %s from certificate transparency + scan" % (len(crt), apex)))
        names += clean_names(got, apex) + crt
    names = sorted(set(names))
    wrote = write_subdomains(names, folder)
    if wrote:
        sub_blocks.append(("cat subdomains.txt", (folder / "subdomains.txt").read_text()))

    # 5. screenshots ------------------------------------------------------
    print("[mission] 5/6 landing pages")
    landing: list[tuple[str, str, Path | None, str]] = []   # caption, cmd, png, kind
    if can_shoot:
        for o in live:
            dest = folder / "raw" / ("landing-%s.png" % slug(urlsplit(o).netloc))
            ok = screenshot(o, dest)
            landing.append(("Target landing page %s" % o,
                            "chromium --headless --screenshot --host-resolver-rules='%s' %s"
                            % (resolver_rules(o), o), dest if ok else None, "target"))
        seen_dom: set[str] = set()
        for r in assoc_probes:
            if r["domain"] in seen_dom:
                continue
            seen_dom.add(r["domain"])
            url = "%s://%s:%d/" % (r["scheme"], r["domain"], r["port"])
            dest = folder / "raw" / ("landing-%s.png" % slug(r["domain"]))
            ok = screenshot(url, dest, resolve_to=(r["domain"], r["ip"]))
            landing.append(("Landing page of other base domain %s (served by %s)" % (url, r["ip"]),
                            "chromium --headless --screenshot --host-resolver-rules='%s' %s"
                            % (resolver_rules(url, (r["domain"], r["ip"])), url),
                            dest if ok else None, "assoc"))

    # verdict: the scan's own DB plus what the mission itself reached -----
    reached_web = len(db["web"]) + len(live)
    v = decide(db["findings"], len(db["hosts"]), reached_web, err, scanner_gaps(runs))
    queue = wu.write_vuln_queue(folder, v.full_findings)

    # steps + numbered evidence (each capture shows the command and its output)
    def shot(step, caption, blocks, key, image=None):
        if can_shoot:
            step.shots.append(wu.evidence_shot(folder, caption, blocks, name=key, image=image))

    steps = []
    s1 = wu.Step(title="Confirmed the in-scope target answers",
                 purpose="", tools=["curl"] if tools.have("curl") else ["assay"],
                 commands=[c for c, _ in reach_blocks],
                 result="%d of %d origin(s) reachable: %s" % (
                     len(live), len(reach), ", ".join(live) or "none"))
    shot(s1, "Reachability check", reach_blocks or [("(no in-scope origin)", "")], "s1-reach")
    steps.append(s1)
    s2 = wu.Step(title="Spidered the target with %s" % ("katana" if tool == "katana" else "the native spider"),
                 purpose="", tools=[tool if tool == "katana" else "assay"],
                 commands=[c for c, _ in spider_blocks],
                 result="%d in-scope URL(s) found, each on the origin it started from; "
                        "spider report attached (spider-report.txt)" % len(rows),
                 artifacts=["spider-report.txt", "spider-report.json"])
    shot(s2, "Spider (%s)" % tool, spider_blocks or [("(nothing reachable to spider)", "")], "s2-spider")
    steps.append(s2)
    scan_cmd = "assay scan " + _sh(full_args)
    scan_blocks = [(scan_cmd, (folder / "scanner-report.txt").read_text()
                    if (folder / "scanner-report.txt").exists() else "")]
    for r in runs:
        if r.get("tool") in ("nuclei",) and r.get("argv"):
            try:
                argv = json.loads(r["argv"]) if r["argv"].startswith("[") else r["argv"].split()
            except ValueError:
                argv = [r["argv"]]
            scan_blocks.append((_sh(argv), "exit %s, %s" % (r.get("rc"), r.get("state"))))
    scanners = sorted({r["tool"] for r in runs if r.get("tool") in ("nuclei", "ffuf", "sqlmap", "arjun")})
    s3 = wu.Step(title="Ran the vulnerability scanner (assay%s) seeded with the spider's URLs"
                       % (", " + ", ".join(scanners) if scanners else ""),
                 purpose="", tools=["assay"] + scanners, commands=[scan_cmd],
                 result="%d finding(s) in the scan's report (%s); scanner report attached "
                        "(scanner-report.txt, report.html)" % (
                            len(db["findings"]),
                            ", ".join("%d %s" % (sum(f.get("triage") == t for f in db["findings"]), t)
                                      for t in ("CHASE", "LOOK", "NOTE"))),
                 artifacts=scanner_files + ["report.html"])
    shot(s3, "Vulnerability scan", scan_blocks, "s3-scan")
    steps.append(s3)
    s4 = wu.Step(title="Checked the target IP(s) %s on other ports for other base domains "
                       "(port sweep, reverse DNS, TLS certificate names, Host-header requests)"
                       % ", ".join(ips) if ips else "Checked for other base domains (no target IP resolved)",
                 purpose="", tools=[t for t in ("nmap", "dig", "openssl", "curl") if tools.have(t)] or ["assay"],
                 commands=[c for c, _ in assoc_blocks],
                 result=("%d other base domain(s): %s" % (len(assoc), ", ".join(assoc)))
                 if assoc else "no other base domains are served from the target IP",
                 artifacts=["associated-domains.json"])
    shot(s4, "Other base domains on the target IP", assoc_blocks or [("(no IP)", "")], "s4-assoc")
    steps.append(s4)
    s5 = wu.Step(title="Captured landing pages of the target%s"
                       % (" and each other base domain" if assoc else ""),
                 purpose="", tools=["chromium (headless)"], commands=[c for _, c, _, _ in landing],
                 result="%d landing page(s) captured" % sum(1 for x in landing if x[2]))
    for i, (cap, cmd, png, _kind) in enumerate(landing):
        if png is not None:
            shot(s5, cap, [(cmd, "screenshot saved: %s" % png.name)], "s5-landing-%d" % i, image=png)
        else:
            s5.shots.append(wu.Shot(cap, None))
    steps.append(s5)
    s6 = wu.Step(title="Enumerated subdomains of %s" % (", ".join(apexes) or "the target"),
                 purpose="", tools=(["subfinder"] if tools.have("subfinder") else []) + ["crt.sh"],
                 commands=[c for c, _ in sub_blocks],
                 result=("%d subdomain(s) found; list attached (subdomains.txt)" % len(names))
                 if wrote else "no subdomains found",
                 artifacts=["subdomains.txt"] if wrote else [])
    shot(s6, "Subdomain enumeration", sub_blocks or [("(no domain)", "")], "s6-subdomains")
    steps.append(s6)

    wu.number_screens(folder, steps)
    attachments = [n for n in ("spider-report.txt", "spider-report.json", "scanner-report.txt",
                               "scanner-report.json", "report.html", "subdomains.txt",
                               "associated-domains.json", "vuln-queue.md", "activity.log")
                   if (folder / n).exists()]
    used: list[tuple[str, str]] = [("assay", wu.tool_version("assay"))]
    for t in ("curl", "katana", "nuclei", "nmap", "dig", "openssl", "subfinder"):
        if any(t in st.tools for st in steps) and tools.have(t):
            used.append((t, wu.tool_version(t)))
    if can_shoot:
        used.append(("chromium (headless)", wu.tool_version("chromium")))
    used.append(("crt.sh (certificate transparency)", ""))
    summary = (
        "Confirmed %s answers, spidered it (%d URLs), ran the vulnerability scanner "
        "seeded with those URLs (%d findings recorded), checked the target IP%s on "
        "%d web port(s) for other base domains (%d found), captured landing pages, "
        "and enumerated subdomains (%d found)." % (
            ", ".join(live) or "the target", len(rows), len(db["findings"]),
            "s " + ", ".join(ips) if len(ips) > 1 else (" " + next(iter(ips)) if ips else ""),
            len(MISSION_WEB_PORTS), len(assoc), len(names)))
    if queue is None and v.full_findings:
        notes.append("vuln queue file could not be written")
    write_conclusion(folder / "conclusion.md", ", ".join(live) or codename, v,
                     ", ".join(ips), assoc, assoc_probes,
                     [c for st in steps for c in st.commands], attachments, notes)
    attachments.append("conclusion.md")
    md, html_path = wu.write_writeup(
        folder, codename=codename, assets=scope_assets(sc, live or [r["origin"] for r in reach]),
        verdict=v, steps=steps, tools_used=used, summary=summary, attachments=attachments,
        notes=notes, started=started, finished=_now())
    dest = out / ("mission-%s.zip" % codename)
    added = bundle(folder, dest)
    print("[mission] %s - write-up: %s" % (v.result, html_path))
    print("[mission] bundle: %s (%d files)" % (dest, len(added)))
    return v


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if any(a in ("-h", "--help") for a in argv):
        print(__doc__)
        return 0
    if "--version" in argv:
        from assay import version_string
        print(version_string())
        return 0
    ns, scan_args = split_args(argv)
    if not ns.name:
        ns.name = ask_codename(scan_args)
        if ns.name:
            scan_args += ["-n", ns.name]
    scan_args = ask_start_menu(ns, scan_args)
    v = mission(scan_args, Path(ns.out), ns.name, not ns.no_screens, ns.skip_scan)
    return 0 if v.passed else 2


if __name__ == "__main__":
    sys.exit(main())
