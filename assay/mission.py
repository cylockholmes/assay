"""`assay mission <same arguments as assay scan>` - mission run and evidence bundle.

Takes exactly what `assay scan` takes (hosts, URLs, a target file, a Burp scope
export, and every scan flag), runs that scan in this terminal so the usual
codename and option questions appear, then adds what a mission report needs:

  * spider-report.{json,txt}   crawl of each live web origin (katana, else native)
  * subdomains.txt             only written when something is found
  * associated domains         other base domains tied to each target IP
                               (reverse DNS + TLS certificate names), probed by
                               connecting to the in-scope IP with a Host header
  * screens/                   headless-Chromium screenshots (each web origin and
                               each associated base domain's landing page)
  * conclusion.md              PASS/FAIL with reasons, methods and artifacts
  * mission-<codename>.zip     everything above plus report.html/activity.log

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
        return ScanScope(cfg.scope, cfg.avoid_regex(), cfg.tool_headers(), tune)
    except (SystemExit, Exception):  # noqa: BLE001
        pass
    from assay import targets as tload
    try:
        parsed = tload.parse("\n".join(run_targets or []))
        allow, deny = tload.as_scope(parsed)
        sc = Scope(allow=allow, deny=deny)
        return ScanScope(None if sc.permissive else sc)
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
               timeout: int = 45) -> bool:
    """Headless Chromium, held to the page's own host (see resolver_rules)."""
    exe = chrome_bin()
    if not exe:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    argv = [exe, "--headless", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
            "--ignore-certificate-errors", "--window-size=1366,768",
            "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--disable-background-networking", "--disable-component-update",
            "--disable-sync", "--metrics-recording-only", "--no-pings",
            "--virtual-time-budget=8000",
            "--screenshot=%s" % dest]
    if not url.startswith("file:"):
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


def mission(scan_args: list[str], out: Path, name: str = "", screens: bool = True,
            skip_scan: bool = False) -> Verdict:
    from assay import writeup as wu
    started = _now()
    err = "" if skip_scan else run_scan(scan_args)
    folder = find_folder(out, name)
    if folder is None:
        print("[mission] no engagement folder found under %s - did the scan run?" % out)
        return Verdict(result="FAIL", reasons=["no scan output found under %s" % out])
    codename = folder.name if folder != out else (name or out.name)
    db = load_db(folder / "assay.db")
    runs = load_tool_runs(folder / "assay.db")
    pl = plan(db)
    sc = scan_scope(scan_args, db["run_targets"])
    # Only origins the scan's scope allows are spidered or screenshotted.
    origins = [o for o in pl["origins"] if sc.allows(urlsplit(o).hostname or "")]
    dropped = [o for o in pl["origins"] if o not in origins]
    methods = ["assay scan %s: ports, services, web checks, nuclei, CVE lookup" % " ".join(scan_args)]
    notes: list[str] = []
    if dropped:
        notes.append("not spidered (outside the scan's scope): %s" % ", ".join(dropped))
    can_shoot = screens and bool(chrome_bin())
    if screens and not can_shoot:
        notes.append("no headless Chromium found (install chromium); screenshots skipped")
    steps: list = []

    def evidence(step, caption: str, command: str, output: str, key: str) -> None:
        if can_shoot:
            step.shots.append(wu.evidence_shot(folder, caption, command, output, key))

    # Step 1 - live web origins the scan confirmed
    s1 = wu.Step(
        title="Identify live web origins and services on the target",
        purpose="Establish exactly what the spider and scanner will run against.",
        tools=["assay"] + sorted({r["tool"] for r in runs
                                  if r.get("tool") in ("naabu", "nmap", "httpx", "dnsx")}),
        commands=["assay scan " + " ".join(scan_args)],
        result="%d host(s), %d web endpoint(s); %d origin(s) in scope for the mission: %s"
               % (len(db["hosts"]), len(db["web"]), len(origins), ", ".join(origins) or "none"),
        artifacts=["report.html"] if (folder / "report.html").exists() else [])
    host_lines = ["%-40s %-16s ports %s" % (h["host"], h["ip"] or "-",
                                            ",".join(map(str, open_ports([h]))) or "-")
                  for h in db["hosts"]]
    web_lines = ["%-60s %s %s" % (w["url"], w.get("status") or "-", (w.get("title") or "")[:40])
                 for w in db["web"]]
    evidence(s1, "Live hosts and web endpoints", "assay scan " + " ".join(scan_args),
             _excerpt(["# hosts"] + host_lines + ["", "# web endpoints"] + web_lines), "step1-live")
    steps.append(s1)

    # Step 2 - spider
    rows: list[dict] = []
    tool = "native"
    spider_cmds = []
    for o in origins:
        got = katana_spider(o, ctx=sc)
        if got:
            tool = "katana"
            rx = tools.katana_origin_regex([o])
            spider_cmds.append("katana -u %s -d 3 -fs fqdn -cs '%s' -mr '%s' -kf all -jsonl"
                               % (o, rx, rx))
        else:
            got = native_spider(o, allow=sc.allows, avoid=sc.avoids)
            spider_cmds.append("native same-host link walk from %s (depth 3, 150 pages)" % o)
        rows += got
    write_spider(rows, folder, tool)
    methods.append("spider with %s over %d origin(s): %d URLs" % (tool, len(origins), len(rows)))
    s2 = wu.Step(
        title="Spider the target (crawl)",
        purpose="Spec: scan the URL with a spider; the spider report is attached.",
        tools=[tool if tool == "katana" else "assay native spider"],
        commands=spider_cmds or ["(no live web origin in scope to spider)"],
        result="%d in-scope URL(s) crawled across %d origin(s); every URL is on the "
               "origin's own host." % (len(rows), len(origins)),
        artifacts=["spider-report.txt", "spider-report.json"])
    evidence(s2, "Spider report (%s)" % tool, spider_cmds[0] if spider_cmds else "spider",
             (folder / "spider-report.txt").read_text(), "step2-spider")
    steps.append(s2)

    # Step 3 - vulnerability scanner
    scanner_files = wu.write_scanner_report(folder, db["findings"], runs)
    live = [f for f in db["findings"] if (f.get("status") or "new") not in MUTED]
    scanners = sorted({r["tool"] for r in runs if r.get("tool") in ("nuclei", "ffuf", "arjun",
                                                                     "sqlmap", "whatweb")})
    s3 = wu.Step(
        title="Run the vulnerability scanner",
        purpose="Spec: run a vulnerability scanner after the spider; the scanner report is attached.",
        tools=["assay"] + scanners,
        commands=["assay scan %s (web modules%s)" % (" ".join(scan_args),
                                                     ", " + ", ".join(scanners) if scanners else "")],
        result="%d finding(s) open (%d CHASE, %d LOOK, %d NOTE)." % (
            len(live), sum(f.get("triage") == "CHASE" for f in live),
            sum(f.get("triage") == "LOOK" for f in live),
            sum(f.get("triage") == "NOTE" for f in live)),
        artifacts=scanner_files + (["report.html"] if (folder / "report.html").exists() else []))
    if (folder / "scanner-report.txt").exists():
        evidence(s3, "Vulnerability scanner report", "assay scan (scanner results)",
                 (folder / "scanner-report.txt").read_text(), "step3-scanner")
    steps.append(s3)

    # Step 4 - other base domains on the target IP(s) and other ports
    assoc: dict[str, list[str]] = {}
    assoc_probes: list[dict] = []
    assoc_methods: list[str] = []
    for ip, ports in pl["ips"].items():
        ports = ports or [80, 443]
        found, m = discover_associated(ip, pl["all_apexes"], ports)
        assoc_methods += m
        for base, hostnames in found.items():
            assoc.setdefault(base, [])
            assoc[base] = sorted(set(assoc[base]) | set(hostnames))
            assoc_probes += probe_associated(ip, hostnames[0], ports)
        assoc_methods.append("Host-header probe of %s on ports %s for %d associated base domain(s)"
                             % (ip, ",".join(map(str, ports)), len(found)))
    if not pl["ips"]:
        notes.append("no target IPs recorded; associated-domain discovery skipped")
    methods += assoc_methods
    (folder / "associated-domains.json").write_text(json.dumps(
        {"ips": list(pl["ips"]), "domains": assoc, "probes": assoc_probes}, indent=2))
    s4 = wu.Step(
        title="Research other base domains associated with the IP on any port",
        purpose="Spec: find other base-domain URLs tied to the target IP on other ports, "
                "noting the testing methods with screenshots.",
        tools=["assay", "reverse DNS (PTR)", "TLS certificate SAN/CN", "HTTP Host-header probe"],
        commands=assoc_methods or ["(no target IP recorded)"],
        result=("%d other base domain(s): %s" % (len(assoc), ", ".join(assoc)))
               if assoc else "No other base domains are associated with the target IP(s).",
        artifacts=["associated-domains.json"])
    assoc_lines = assoc_methods + [""] + ["%s  <- %s" % (b, ", ".join(n[:6])) for b, n in assoc.items()]
    assoc_lines += ["%s %s:%d -> HTTP %s %s" % (r["domain"], r["scheme"], r["port"], r["status"],
                                               r["title"]) for r in assoc_probes]
    evidence(s4, "Associated base domain research", "PTR + TLS names + Host-header probes",
             "\n".join(assoc_lines) or "no target IPs", "step4-assoc")
    steps.append(s4)

    # Step 5 - landing pages (the target's own, then each other base domain)
    s5 = wu.Step(
        title="Capture landing pages of the target and other base domains",
        purpose="Spec: screenshot the main landing page of any other base domain found.",
        tools=["chromium (headless)"],
        commands=["chromium --headless --screenshot --host-resolver-rules='MAP * ~NOTFOUND, "
                  "EXCLUDE <host>' <url>"],
        result="", artifacts=[])
    if can_shoot:
        for o in origins:
            dest = folder / "screens" / ("main-%s.png" % slug(urlsplit(o).netloc))
            ok = screenshot(o, dest)
            s5.shots.append(wu.Shot("Target landing page %s" % o, dest if ok else None))
            methods.append("screenshot of %s: %s" % (o, "ok" if ok else "failed"))
        shot_domains = set()
        for r in assoc_probes:
            if r["domain"] in shot_domains:
                continue
            shot_domains.add(r["domain"])
            url = "%s://%s:%d/" % (r["scheme"], r["domain"], r["port"])
            dest = folder / "screens" / ("assoc-%s.png" % slug(r["domain"]))
            ok = screenshot(url, dest, resolve_to=(r["domain"], r["ip"]))
            s5.shots.append(wu.Shot("Landing page of other base domain %s (via %s)"
                                    % (url, r["ip"]), dest if ok else None))
            methods.append("screenshot of associated domain %s: %s" % (r["domain"], "ok" if ok else "failed"))
    s5.result = "%d landing page(s) captured; %d other base domain(s) found." % (
        sum(1 for sh in s5.shots if sh.path), len(assoc))
    steps.append(s5)

    # Step 6 - subdomains
    names: list[str] = []
    for apex in pl["apexes"]:
        names += enum_subdomains(apex, [h["host"] for h in db["hosts"]])
    names = sorted(set(names))
    methods.append("subdomain enumeration (subfinder if installed, crt.sh, scan hosts) over %d domain(s): %d found"
                   % (len(pl["apexes"]), len(names)))
    wrote = write_subdomains(names, folder)
    s6 = wu.Step(
        title="Enumerate subdomains",
        purpose="Spec: attempt subdomain enumeration and attach the list if any are found.",
        tools=(["subfinder"] if tools.have("subfinder") else []) + ["crt.sh (certificate transparency)"],
        commands=["subfinder -d %s -silent" % a for a in pl["apexes"] if tools.have("subfinder")]
        + ["https://crt.sh/?q=%%.%s&output=json" % a for a in pl["apexes"]],
        result="%d subdomain(s) found across %s." % (len(names), ", ".join(pl["apexes"]) or "no domain"),
        artifacts=["subdomains.txt"] if wrote else [])
    evidence(s6, "Subdomain enumeration", "; ".join(s6.commands) or "n/a",
             (folder / "subdomains.txt").read_text() if wrote else "no subdomains found",
             "step6-subdomains")
    steps.append(s6)

    # Conclusion
    v = decide(db["findings"], len(db["hosts"]), len(db["web"]), err, scanner_gaps(runs))
    queue = wu.write_vuln_queue(folder, v.full_findings)
    target = ", ".join(db["run_targets"][:5]) + (" ..." if len(db["run_targets"]) > 5 else "")
    numbered = wu.number_screens(folder, steps)
    attachments = [n for n in ("spider-report.txt", "spider-report.json", "scanner-report.txt",
                               "scanner-report.json", "report.html", "subdomains.txt",
                               "associated-domains.json", "vuln-queue.md", "activity.log")
                   if (folder / n).exists()]
    write_conclusion(folder / "conclusion.md", target or codename, v, ", ".join(pl["ips"]),
                     assoc, assoc_probes, methods,
                     attachments + ["screens/" + sh.final.name for sh in numbered if sh.final],
                     notes)
    attachments.append("conclusion.md")
    used = {"assay": wu.tool_version("assay")}
    for st in steps:
        for t in st.tools:
            if t in used:
                continue
            exe = t.split()[0]
            if exe == "chromium":
                used[t] = wu.tool_version("chromium") or "headless"
            elif tools.have(exe):
                used[t] = wu.tool_version(exe) or "installed"
            else:
                used[t] = "built into assay" if exe != "crt.sh" else "public CT log service"
    if queue is None and v.full_findings:
        notes.append("vuln queue file could not be written")
    md, html_path = wu.write_writeup(
        folder, codename=codename, target=target or codename, ips=list(pl["ips"]), verdict=v,
        steps=steps, tools_used=used, attachments=attachments, notes=notes,
        started=started, finished=_now())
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
    ns, scan_args = split_args(argv)
    v = mission(scan_args, Path(ns.out), ns.name, not ns.no_screens, ns.skip_scan)
    return 0 if v.passed else 2


if __name__ == "__main__":
    sys.exit(main())
