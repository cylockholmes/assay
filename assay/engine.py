"""Scan orchestration.

Stages run in order; work inside a stage is parallel across targets. Ordering
matters for signal quality: baselines are calibrated before any content check
runs, crawling happens before the active checks so they have real parameters to
inject into, and nuclei runs last so its volume cannot delay the checks that
produce the highest-confidence findings.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections.abc import Callable, Iterable
from urllib.parse import urljoin, urlsplit

from assay import correlate, domains, env, netlas, recon, tools, urls as urlsrc
from assay import credmask, gateway, notify
from assay.burpimport import seed_urls
from assay.session import SessionCanary
from assay.journal import Journal
from assay.oob import OOBSession
from assay.config import Config, Scope
from assay.context import Context
from assay.models import Finding, Port, Target, WebTarget, host_port_from_url, normalize_url
from assay.net import HttpClient
from assay.store import Store
from assay.urls import origin_of

# Ports we will try HTTP against when no service detection says otherwise.
WEB_PORTS = [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 7001, 8081, 9000,
             9090, 9200, 10000, 4443, 8180, 8181, 2375, 5601, 15672]

# AI and ML services listen well outside nmap's top-1000, so a default scan
# never finds them - 11434 and 8265 in particular. They are always added to
# the port specification rather than left to chance, because this class is
# unauthenticated by default and therefore worth the handful of extra probes.
AI_PORTS = [11434, 8265, 6333, 6334, 7860, 7861, 5001, 8001, 8002, 9091, 19530,
            8765, 5173, 3001]

HTTP_SERVICES = {"http", "https", "http-alt", "https-alt", "http-proxy",
                 "ssl/http", "www", "webcache", "tomcat", "nginx"}

# Services that definitively do not speak HTTP. Everything else gets probed,
# because a web application on an arbitrary port is exactly what is worth
# finding - especially on a network where 80 and 443 are proxied noise.
NON_HTTP_SERVICES = {
    "ssh", "ftp", "ftp-data", "telnet", "smtp", "smtps", "submission",
    "domain", "dns", "pop3", "pop3s", "imap", "imaps", "ntp", "snmp",
    "netbios-ns", "netbios-ssn", "microsoft-ds", "ms-sql-s", "mysql",
    "postgresql", "oracle-tns", "rsync", "ldap", "ldaps", "kerberos-sec",
    "vnc", "ms-wbt-server", "sip", "isakmp", "tftp", "nfs", "rpcbind",
    "mongodb", "redis", "memcached", "irc", "xmpp-client",
}

TECH_SIGNATURES: list[tuple[str, str]] = [
    ("WordPress", r"/wp-content/|/wp-includes/|name=[\"']generator[\"'] content=[\"']WordPress"),
    ("Drupal", r"Drupal\.settings|/sites/default/files/|X-Generator: Drupal"),
    ("Joomla", r"/media/jui/|option=com_"),
    ("Laravel", r"laravel_session|XSRF-TOKEN"),
    ("Django", r"csrfmiddlewaretoken|__admin_media_prefix__"),
    ("Rails", r"csrf-param|authenticity_token"),
    ("Spring Boot", r"Whitelabel Error Page|X-Application-Context"),
    ("ASP.NET", r"__VIEWSTATE|X-AspNet-Version|\.aspx"),
    ("Next.js", r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt", r"__NUXT__|/_nuxt/"),
    ("React", r"react(?:-dom)?(?:\.production)?\.min\.js|data-reactroot"),
    ("Angular", r"ng-version=|/runtime\.[0-9a-f]+\.js"),
    ("Vue", r"__vue__|vue(?:\.runtime)?\.min\.js"),
    ("GraphQL", r"__typename|graphql"),
    ("Jenkins", r"X-Jenkins|Jenkins-Agent-Protocols"),
    ("Grafana", r"grafana_session|Grafana"),
    ("Kibana", r"kbn-name|Kibana"),
    ("Swagger UI", r"swagger-ui|swagger-init"),
]


class _Ledger:
    """Adapter handed to tools.LEDGER: writes each tool invocation to the
    Store, stamped with the stage currently running. Kept tiny and holding
    only the store and ctx, not a closure over the whole engine."""

    __slots__ = ("_store", "_ctx")

    def __init__(self, store: Store, ctx: Context) -> None:
        self._store = store
        self._ctx = ctx

    def record(self, tool: str, argv: str, rc: int, state: str,
               duration: float, output: str) -> None:
        self._store.record_tool_run(
            tool=tool, argv=argv, rc=rc, state=state, duration=duration,
            output=output, stage=self._ctx.stage)


class Engine:
    def __init__(self, cfg: Config, progress: Callable | None = None) -> None:
        cfg.ensure_dirs()
        env.augment_path()
        self.cfg = cfg
        self.tune = env.autotune()
        # Explicit CLI values win over autotuning.
        self.tune["concurrency"] = cfg.concurrency
        self.tune["rate"] = cfg.rate
        self.store = Store(cfg.db_path())
        self.http = HttpClient(cfg)
        self.ctx = Context(cfg=cfg, store=self.store, http=self.http, tune=self.tune,
                           tools=tools.available(), progress=progress)
        self.journal = Journal(cfg.out_dir, enabled=cfg.journal)
        self.http.journal = self.journal
        tools.JOURNAL = self.journal
        # Every external command's outcome lands in the verifiable tool-run
        # ledger, stamped with the stage it ran under (Context.stage tracks
        # whatever stage is currently talking).
        tools.LEDGER = _Ledger(self.store, self.ctx)
        # Register the engagement's credentials before anything is recorded,
        # so the ledger, the store and the report mask them from the start.
        credmask.register_headers(self.cfg.tool_headers())
        credmask.register_headers(self.cfg.request_headers())
        # Every external command now reports through the run's progress
        # hook, so a tool that works quietly still shows it is alive.
        tools.PROGRESS = self.ctx.tool_progress
        # Run-wide: every external tool goes through the same proxy and skips
        # the same URLs assay's own client refuses to request.
        tools.PROXY = env.proxy_for_tools(cfg.proxy)
        tools.AVOID = cfg.avoid_regex()
        self.canary: SessionCanary | None = None
        self.started = 0.0

    # ------------------------------------------------------------------
    def run(self) -> Context:
        self.started = time.time()
        self.store.start_run(self.cfg.profile, self.cfg.targets)
        self.journal.open(self.cfg.targets, self.cfg.profile)
        say = self.ctx.say

        # Blind checks mint correlatable payloads; set that up before anything fires.
        self.oob = OOBSession(self.cfg.out_dir, domain=self.cfg.oob_domain,
                              enabled=self.cfg.oob)
        say("oob", self.oob.start())
        self.ctx.oob = self.oob

        if self.cfg.proxy:
            say("session", "target traffic via %s" % self.cfg.proxy)
        if self.cfg.session_check:
            self.canary = SessionCanary(
                self.http, self.cfg.session_check,
                expect=self.cfg.session_expect,
                interval=self.cfg.session_interval,
                say=lambda stage, msg: self.ctx.say(stage, msg),
                notify=notify.from_cfg(self.cfg).needs_input,
                note=self.journal.note)
            self.canary.start()
            say("session", "canary %s every %.0fs"
                % (self.cfg.session_check, self.canary.interval))
        try:
            self._run_stage("resolve", self._stage_resolve)
            if self.cfg.expand:
                self._run_stage("recon", self._stage_recon)
            if self.cfg.portscan:
                self._run_stage("ports", lambda: (
                    self._stage_portscan(),
                    self._stage_discover_hostnames(),
                    self._stage_deep_ports(),
                    self._stage_udp(),
                    self._stage_nmapview(),
                ))
            self._run_stage("probe", self._stage_probe)
            self._persist_inventory()
            if self.cfg.module_enabled("crawl"):
                self._run_stage("urls", self._stage_urls)
            # Content discovery runs after the other URL sources so it can add to
            # the same pool, and before the checks that consume it.
            if self.cfg.opts.get("content_discovery") and self.ctx.web:
                if not self.ctx.has("ffuf"):
                    self.ctx.say("probe", "content discovery skipped: ffuf not installed")
                elif not tools.default_wordlist(self.cfg.profile):
                    self.ctx.say("probe", "content discovery skipped: no wordlist found "
                                          "(install seclists or dirb)")
            self._run_stage("modules:probe", lambda: self._stage_modules("probe"))
            self._run_stage("modules:analyze", lambda: self._stage_modules("analyze"))
            if self.cfg.opts.get("active_web"):
                self._run_stage("modules:active", lambda: self._stage_modules("active"))
            self._run_stage("modules:external", lambda: self._stage_modules("external"))

            self._run_stage("correlate", self._stage_correlate)
        finally:
            if self.canary is not None:
                self.canary.stop()
                say("session", self.canary.summary())
        if self.http.avoided:
            say("session", "%d request(s) skipped by the avoid list (logout, "
                           "delete, password change...)" % self.http.avoided)

        fired = self.oob.fired()
        if fired:
            ledger = self.oob.flush_ledger()
            say("oob", "%d payload(s) fired - correlate in your collaborator%s"
                % (fired, (" - ledger: %s" % ledger) if ledger else ""))
        self.oob.stop()

        self.journal.close()
        if self.cfg.journal:
            say("journal", "%d request(s) and %d command(s) recorded - replay.sh"
                % (self.journal.requests, self.journal.commands))
        self.store.finish_run()
        say("done", "%d finding(s) in %.0fs, %d request(s)%s"
            % (self.store.counts().get("total", 0), time.time() - self.started,
               self.http.attempts,
               " (%d failed)" % self.http.failures if self.http.failures else ""))
        if self.http.throttle_events:
            say("pacing", "target throttled us %d time(s); rate was reduced "
                          "automatically" % self.http.throttle_events)
        self.http.close()
        blocked = self.http.blocked_hosts()
        if blocked:
            say("scope", "blocked %d out-of-scope host(s): %s"
                % (len(blocked), ", ".join(blocked[:5])))
        return self.ctx

    def _run_stage(self, name: str, fn: Callable[[], None]) -> None:
        """Wrap one named top-level stage for the operator's skip key and
        the durable record --resume reads.

        Clears tools.SKIP before running: a skip is left set for the rest of
        whatever stage it was pressed during (see tools.SKIP's own comment),
        and without this, a skip pressed near the end of one stage would
        still be sitting there when the next stage's very first tool call
        checked it, cutting that one short too for no reason the operator
        asked for.

        An exception is recorded as "failed" and re-raised - never silently
        turned into "skipped", which would make --resume trust a stage that
        actually crashed. A stage the process dies inside entirely (killed,
        not raised) is left at whatever stage_started() wrote: "running",
        which --resume must treat the same as never having finished.
        """
        tools.SKIP.clear()
        sid = self.store.stage_started(name)
        try:
            fn()
        except Exception:
            self.store.stage_finished(sid, "failed")
            raise
        status = "skipped" if tools.SKIP.is_set() else "completed"
        self.store.stage_finished(sid, status)

    # -- stage 1: resolve ------------------------------------------------
    def _stage_resolve(self) -> None:
        self.ctx.say("resolve", "expanding %d target spec(s)" % len(self.cfg.targets))
        targets: dict[str, Target] = {}
        seeds: list[WebTarget] = []

        for raw in self.cfg.targets:
            raw = raw.strip()
            if not raw or raw.startswith("#"):
                continue
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
                host, port, scheme = host_port_from_url(raw)
                if not self.cfg.scope.allows(host):
                    continue
                t = targets.setdefault(host, Target(raw=raw, host=host, kind="url"))
                if not any(p.port == port for p in t.ports):
                    t.ports.append(Port(port=port, service=scheme,
                                        tunnel="ssl" if scheme == "https" else ""))
                seeds.append(WebTarget(url=normalize_url(raw), host=host, port=port,
                                       scheme=scheme))
                continue
            for host in self._expand(raw):
                if self.cfg.scope.allows(host):
                    targets.setdefault(host, Target(raw=raw, host=host))

        for t in targets.values():
            t.ip = self._resolve(t.host)
            if t.ip:
                t.resolved = [t.ip]
        self.ctx.targets = list(targets.values())
        self.ctx.web = seeds
        self.ctx.say("resolve", "%d host(s), %d seeded URL(s)"
                     % (len(self.ctx.targets), len(seeds)))

    @staticmethod
    def _expand(raw: str, cap: int = 1024) -> list[str]:
        if "/" in raw:
            try:
                net = ipaddress.ip_network(raw, strict=False)
                if net.num_addresses > cap:
                    return [str(net.network_address)]
                return [str(ip) for ip in net.hosts()] or [str(net.network_address)]
            except ValueError:
                pass
        return [raw.split("/")[0]]

    @staticmethod
    def _resolve(host: str) -> str:
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass
        try:
            return socket.gethostbyname(host)
        except (socket.gaierror, OSError):
            return ""

    # -- stage 1b: surface expansion --------------------------------------
    def _stage_recon(self) -> None:
        """Grow the target list before scanning it.

        Permutation and resolution touch only DNS. Archive and CT-log lookups
        touch a third party, so they stay behind --passive.
        """
        apexes: dict[str, set[str]] = {}
        for t in self.ctx.targets:
            if t.is_ip:
                continue
            apex = domains.registrable(t.host)
            if apex:
                apexes.setdefault(apex, set()).add(t.host)
        if not apexes:
            return

        known = {t.host for t in self.ctx.targets}
        candidates: set[str] = set()

        for apex, hosts in apexes.items():
            if self.cfg.passive:
                found, via = recon.passive_subdomains(apex, self.http)
                if via:
                    self.ctx.say("recon", "%s: %d name(s) from %s"
                                 % (apex, len(found), via))
                    candidates.update(found)
            candidates.update(recon.permute(hosts, apex,
                                            cap=120 if self.cfg.profile == "quick" else 400))

            wordlist = tools.dns_wordlist(self.cfg.profile) if self.ctx.has("dnsx") else None
            if wordlist:
                wl_hosts = recon.wordlist_subdomains(apex, wordlist)
                candidates.update(wl_hosts)
                self.ctx.say("recon", "%s: %d candidate(s) from %s"
                             % (apex, len(wl_hosts), os.path.basename(wordlist)))

        candidates -= known
        candidates = {c for c in candidates if self.cfg.scope.allows(c)}
        if not candidates:
            self.ctx.say("recon", "no new in-scope candidates")
            return

        self.ctx.say("recon", "resolving %d candidate name(s)" % len(candidates))
        resolved = recon.resolve_bulk(sorted(candidates),
                                      workers=self.tune["concurrency"])

        # Discard anything that merely matched a wildcard record.
        wildcards: set[str] = set()
        for apex in apexes:
            wildcards |= recon.wildcard_ips(apex)
        added = 0
        for host, ip in sorted(resolved.items()):
            if ip in wildcards or host in known:
                continue
            self.ctx.targets.append(Target(raw=host, host=host, ip=ip,
                                           resolved=[ip], tags=["expanded"]))
            added += 1
        self.ctx.say("recon", "surface expanded by %d host(s)%s"
                     % (added, " (%d wildcard hits discarded)"
                        % (len(resolved) - added) if len(resolved) > added else ""))

    # -- stage 2: port scan ----------------------------------------------
    def _stage_portscan(self) -> None:
        targets = [t for t in self.ctx.targets if t.kind != "url"]
        targets = self._skip_already_scanned(targets)
        self._portscan(targets)

    # -- scan history: skip hosts already covered, record what gets done ----
    def _skip_already_scanned(self, targets: list[Target]) -> list[Target]:
        """Drop hosts a previous run already swept thoroughly enough, loading
        their stored ports so the rest of the pipeline still sees them.

        New hosts (never recorded) and ones only partially swept (a narrower
        spec, or a sweep that timed out) are always kept. --rescan keeps
        everything. The decision itself - whether to honour the history at all
        - is made once in cli before the live view starts and arrives as
        cfg.rescan, so nothing here blocks on a prompt mid-render.
        """
        if self.cfg.rescan or not targets:
            return targets
        # Coverage is keyed on the profile's port spec, not the AI-port-
        # augmented one: _with_ai_ports always adds the same handful of ports
        # to every sweep, so they are covered whenever the base spec is, and
        # keeping them out of the key makes "top-1000" comparable to "all".
        spec = self.cfg.opts.get("port_spec", "top-1000")
        hist = self.store.scan_history()
        if not hist:
            return targets
        done, fresh = [], []
        for t in targets:
            row = hist.get(t.host)
            if (row is not None and not int(row["timed_out"] or 0)
                    and tools.spec_covers(row["port_spec"], spec)):
                done.append(t)
            else:
                fresh.append(t)
        if not done:
            return targets
        self._load_stored_ports(done)
        self.ctx.say("ports", "%d host(s) already fully scanned (%s) in an earlier "
                              "run - skipping; %d new/partial to scan "
                              "(--rescan redoes all)" % (len(done), spec, len(fresh)))
        return fresh

    def _load_stored_ports(self, targets: list[Target]) -> None:
        """Repopulate t.ports for a skipped host from the store, so probing
        and the modules run on it without re-sweeping."""
        by_host = {r["host"]: r for r in self.store.host_rows()}
        for t in targets:
            row = by_host.get(t.host)
            if row is None:
                continue
            try:
                data = json.loads(row["data"] or "{}")
            except ValueError:
                continue
            ports = []
            for d in data.get("ports", []):
                try:
                    ports.append(Port(**d))
                except TypeError:
                    pass
            if ports:
                t.ports = ports
            if row["ip"] and not t.ip:
                t.ip = row["ip"]

    def _record_coverage(self, hosts: list[str], spec: str) -> None:
        """Note in the scan history that these hosts were swept at `spec`.
        A host in the just-finished sweep's missed set is recorded as timed
        out, so it is re-swept next time rather than treated as complete."""
        missed = getattr(self, "_sweep_missed", set())
        by_host = {t.host: t for t in self.ctx.targets}
        for h in hosts:
            t = by_host.get(h)
            self.store.record_scan_complete(
                h, (t.ip if t else "") or "", spec, h in missed,
                covers=tools.spec_covers)

    # -- stage 2c: UDP sweep (curated ports, on by default) ---------------
    def _stage_udp(self) -> None:
        """Curated-port UDP sweep over every host, merged into each target's
        ports. On by default; cfg.udp is cleared by --no-udp and --safe. UDP
        results carry their honest open|filtered state, never relabelled open.
        """
        if not self.cfg.udp:
            return
        if not self.ctx.has("nmap"):
            self.ctx.say("ports", "UDP sweep skipped: nmap not installed")
            return
        targets = [t for t in self.ctx.targets if t.kind != "url"]
        hosts = [t.host for t in targets]
        if not hosts:
            return
        self.ctx.say("ports", "UDP sweep (%d curated port(s)) across %d host(s)"
                     % (len(tools.UDP_PORTS), len(hosts)))
        results = tools.nmap_udp_scan(hosts, self.tune, out_dir=self.cfg.out_dir)
        by_host = {t.host: t for t in targets}
        by_ip = {t.ip: t for t in targets if t.ip}
        found = 0
        for addr, nh in results.items():
            t = by_ip.get(addr) or by_host.get(addr)
            if t is None:
                continue
            # Extend, don't replace: the TCP scan already populated t.ports.
            existing = {(p.port, p.proto) for p in t.ports}
            for p in nh.ports:
                if (p.port, p.proto) not in existing:
                    t.ports.append(p)
                    found += 1
            self.store.save_host(t.host, t.ip or "", {
                "ports": [p.__dict__ for p in t.ports]})
        self.ctx.say("ports", "UDP sweep found %d responding port(s)" % found)

    # -- stage 2b: deep TCP wave (obscure ports, serial) ------------------
    def _stage_deep_ports(self) -> None:
        """A second, full-range naabu sweep to catch obscure TCP ports the
        profile's top-N sweep misses (dev/debug/management interfaces on odd
        ports), then nmap -sV on just the newly-found ports.

        Serial by design - run after the main nmap, not overlapped with it:
        two scanners hitting one host at once is noisier and trips rate limits,
        which on an authorized-but-watched engagement is not worth the
        wall-clock. Skipped for the 'deep' profile, whose first sweep is
        already full-range, and disabled by --no-deep-ports.
        """
        if not self.cfg.deep_ports:
            return
        if not (self.ctx.has("naabu") and self.ctx.has("nmap")):
            return
        if self.cfg.opts.get("port_spec") == "all":
            return  # the initial sweep already covered every port
        if self.cfg.profile == "quick":
            # quick promises minutes per target; a 65,535-port sweep took 11
            # of 14 minutes on a single lab host. standard/deep still do it.
            self.ctx.say("ports", "quick profile: full-range sweep skipped "
                                  "(use -p standard or deep for all ports)")
            return
        targets = [t for t in self.ctx.targets if t.kind != "url"]
        hosts = [t.host for t in targets]
        if not hosts:
            return
        # Netlas already knows many hosts' ports: use them instead of probing
        # 65535 ports per host, and sweep only the hosts it has nothing on.
        indexed = self._netlas_ports(hosts)
        need = [h for h in hosts if h not in indexed]
        if indexed:
            self.ctx.say("ports", "deep sweep: Netlas covers %d of %d host(s); "
                                  "sweeping the other %d" % (len(indexed), len(hosts), len(need)))
        need = self._fit_deep_budget(need, targets)
        swept: dict[str, list[int]] = {}
        if need:
            self.ctx.say("ports", "deep naabu sweep (all ports) across %d host(s)" % len(need))
            swept = self._naabu(need, "all", "deep")
        for h, ps in indexed.items():
            swept.setdefault(h, [])
            swept[h] = sorted(set(swept[h]) | set(ps))
        known = {p.port for t in targets for p in t.ports if p.proto == "tcp"}
        new_ports = sorted({p for ports in swept.values() for p in ports} - known)
        if not new_ports:
            self.ctx.say("ports", "deep sweep found no additional ports")
            return
        self.ctx.say("ports", "deep sweep found %d new port(s); nmap -sV on those"
                     % len(new_ports))
        spec = ",".join(str(p) for p in new_ports)
        shosts = self._resolve_swept_hosts(targets, swept.keys()) or hosts
        try:
            results = tools.nmap_scan(shosts, spec, self.tune,
                                      out_dir=self.cfg.out_dir, xml_prefix="nmap-deep")
        except tools.NmapFailed as exc:
            self.ctx.say("ports", "nmap failed on the deep-sweep ports (%s); %d naabu "
                                  "candidate(s) left unverified" % (exc, len(new_ports)))
            return
        self._reconcile_naabu({h: [p for p in ps if p in set(new_ports)]
                               for h, ps in swept.items()}, results, "nmap-deep")
        by_host = {t.host: t for t in targets}
        by_ip = {t.ip: t for t in targets if t.ip}
        added = 0
        for addr, nh in results.items():
            t = by_ip.get(addr) or by_host.get(addr)
            if t is None:
                continue
            existing = {(p.port, p.proto) for p in t.ports}
            for p in nh.ports:
                if (p.port, p.proto) not in existing:
                    t.ports.append(p)
                    added += 1
            self.store.save_host(t.host, t.ip or "", {
                "ports": [p.__dict__ for p in t.ports]})
        self.ctx.say("ports", "deep sweep added %d fingerprinted port(s)" % added)

    def _netlas_ports(self, hosts: list[str]) -> dict[str, list[int]]:
        """Ports Netlas has indexed for these hosts (candidates, not facts).

        Empty unless NETLAS_API_KEY is set and passive sources are allowed. The
        answers are cached under raw/, so a resumed scan or the deep wave does
        not ask twice.
        """
        if not (self.cfg.netlas and self.cfg.passive and netlas.available()):
            return {}
        memo = getattr(self, "_netlas_memo", None)
        if memo is None:
            memo = self._netlas_memo = {}
        raw_dir = os.path.join(self.cfg.out_dir, "raw")
        try:
            os.makedirs(raw_dir, exist_ok=True)
        except OSError:
            pass
        todo = [h for h in hosts if h not in memo]
        if todo:
            got = netlas.lookup(todo, say=lambda m: self.ctx.say("ports", m),
                                cache_path=os.path.join(raw_dir, "netlas-cache.json"),
                                stop=tools.SKIP)
            for h in todo:
                memo[h] = got.get(h, [])
        out = {h: memo[h] for h in hosts if memo.get(h)}
        if out:
            self.ctx.say("ports", "netlas knows ports for %d of %d host(s)"
                         % (len(out), len(hosts)))
        return out

    def _fit_deep_budget(self, hosts: list[str], targets: list[Target]) -> list[str]:
        """Trim the deep wave to the time budget, instead of letting it run for
        days and time out batch after batch.

        A full-range sweep is 65535 probes per host; at the constrained 300/s
        that is ~3.6 minutes per host, so thousands of hosts is weeks. Hosts
        that already answered somewhere are kept first (a host with nothing
        open in the main sweep is the likeliest to be filtered). Whatever is
        dropped is written to raw/unscanned-deep-budget.txt and said plainly.
        """
        budget = self.cfg.deep_budget_hours * 3600.0
        if not hosts or budget <= 0:
            return hosts
        total = tools.sweep_seconds(len(hosts), "all", self.tune)
        if total <= budget:
            return hosts
        live = {t.host for t in targets if t.ports}
        ordered = [h for h in hosts if h in live] + [h for h in hosts if h not in live]
        per_host = tools.sweep_seconds(1, "all", self.tune)
        keep = max(0, int(budget // per_host))
        kept, dropped = ordered[:keep], ordered[keep:]
        self.ctx.say("ports", "deep sweep of %d host(s) would take ~%.0fh (budget %.0fh): "
                              "sweeping %d, skipping %d - raise --deep-budget or use "
                              "--no-deep-ports"
                     % (len(hosts), total / 3600.0, budget / 3600.0, len(kept), len(dropped)))
        try:
            with open(os.path.join(self.cfg.out_dir, "raw", "unscanned-deep-budget.txt"),
                      "w", encoding="utf-8") as fh:
                fh.write("\n".join(dropped) + "\n")
        except OSError:
            pass
        tools._ledger("naabu-coverage", ["naabu", "all", "%d host(s)" % len(hosts)],
                      1, "timeout", 0.0,
                      "deep sweep trimmed to budget; NOT swept (%d): %s"
                      % (len(dropped), ", ".join(dropped[:200])))
        return kept

    # A host that "has" this many open ports almost always has a firewall,
    # SYN proxy or tarpit answering for ports nothing is listening on.
    SUSPECT_PORT_COUNT = 100

    def _reconcile_naabu(self, swept: dict[str, list[int]], results: dict,
                         label: str) -> None:
        """Ledger which of naabu's candidate ports nmap -sV did NOT confirm.

        naabu is a fast SYN sweep: its output is candidates, and it is prone
        to false positives against anything that answers for closed ports.
        Only nmap's result is treated as fact, so say plainly what dropped
        out instead of leaving naabu's raw list in the report unqualified.
        """
        if not swept:
            return
        lines: list[str] = []
        total_dropped = 0
        for addr, ports in sorted(swept.items()):
            cand = sorted(set(ports))
            nh = results.get(addr)
            if nh is None:
                lines.append("%s: nmap returned no data for this host "
                             "(%d naabu candidate(s) unverified)" % (addr, len(cand)))
                continue
            confirmed = {p.port for p in nh.ports if p.proto == "tcp"}
            dropped = [x for x in cand if x not in confirmed]
            total_dropped += len(dropped)
            if not dropped:
                continue
            note = ""
            if len(cand) >= self.SUSPECT_PORT_COUNT:
                note = (" - naabu reported %d ports here; likely a firewall/tarpit "
                        "answering for closed ports" % len(cand))
            shown = ",".join(str(x) for x in dropped[:30])
            more = " (+%d more)" % (len(dropped) - 30) if len(dropped) > 30 else ""
            lines.append("%s: %d of %d naabu candidate(s) NOT confirmed by nmap: %s%s%s"
                         % (addr, len(dropped), len(cand), shown, more, note))
        body = ("naabu candidates dropped by nmap -sV (not open, do not report):\n"
                + "\n".join(lines)) if lines else \
            "every naabu candidate was confirmed open by nmap -sV"
        self.ctx.say("ports", "nmap confirmed naabu's ports except %d candidate(s)"
                     % total_dropped if total_dropped else
                     "nmap confirmed every naabu candidate")
        tools._ledger("naabu-vs-nmap", ["reconcile", label], 0,
                      "findings" if lines else "no-findings", 0.0, body)

    def _naabu(self, hosts: list[str], spec: str, tag: str) -> dict[str, list[int]]:
        """Batched naabu sweep that records what it could not cover.

        Deep scans get a much longer per-batch allowance than the default 3h
        cap, and every profile re-splits and retries a batch that times out.
        Hosts still unswept at the end are written to raw/unscanned-<tag>.txt
        and reported, so a partial sweep is never mistaken for a full one.
        """
        cap = 12 * 3600.0 if self.cfg.profile == "deep" else tools.NAABU_TIMEOUT_CAP
        raw_dir = os.path.join(self.cfg.out_dir, "raw")
        try:
            os.makedirs(raw_dir, exist_ok=True)
        except OSError:
            pass
        found, missed = tools.naabu_sweep(
            hosts, spec, self.tune, batches=self.cfg.sweep_batches,
            max_splits=self.cfg.sweep_max_splits, batch_cap=cap,
            say=lambda m: self.ctx.say("ports", m),
            progress_path=os.path.join(raw_dir, "naabu-progress-%s.json" % tag),
            resume=self.cfg.resume)
        self._sweep_missed = set(missed)
        path = os.path.join(raw_dir, "unscanned-%s.txt" % tag)
        if missed:
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(missed) + "\n")
            except OSError:
                pass
            self.ctx.say("ports", "%d host(s) were NOT fully swept (%s) - rerun with "
                                  "--resume, or raise --sweep-batches; list in %s"
                         % (len(missed), spec, path))
            tools._ledger("naabu-coverage", ["naabu", spec, "%d host(s)" % len(hosts)],
                          1, "timeout", 0.0,
                          "NOT swept (%d): %s" % (len(missed), ", ".join(missed[:200])))
        else:
            try:
                os.unlink(path)
            except OSError:
                pass
        return found

    def _portscan(self, targets: list[Target], xml_prefix: str = "nmap") -> None:
        """Run the naabu-sweep-then-nmap-sV pipeline against exactly these
        targets, populating t.ports (and t.discovered_hostnames) in place.

        Shared by the initial port scan and by _stage_discover_hostnames(),
        so a hostname discovered via reverse DNS gets exactly the same scan
        as every other target instead of a special-cased shortcut. Each
        caller passes its own xml_prefix -- nmap_scan() always writes to
        <prefix>.xml, and a second call in the same run with the same
        prefix would silently overwrite the first's raw XML on disk.
        """
        hosts = [t.host for t in targets]
        if not hosts:
            return
        spec = self.cfg.opts.get("port_spec", "top-1000")
        orig_spec = spec                      # coverage key: profile spec, pre-augmentation
        spec = self._with_ai_ports(spec)
        self._sweep_missed = set()
        swept: dict[str, list[int]] | None = None

        if self.cfg.resume:
            targets = self._apply_resume(targets, xml_prefix)
            hosts = [t.host for t in targets]
            if not hosts:
                return

        # naabu sweeps far faster than nmap; when both are present, use naabu to
        # find the open ports and nmap only to fingerprint them. On a /24 this
        # is the difference between minutes and most of an hour.
        if self.ctx.has("naabu") and self.ctx.has("nmap") and len(hosts) > 1:
            self.ctx.say("ports", "naabu sweep (%s) across %d host(s)"
                         % (spec, len(hosts)))
            indexed = self._netlas_ports(hosts)
            sweep_hosts = ([h for h in hosts if h not in indexed]
                           if self.cfg.netlas_trust else list(hosts))
            if self.cfg.netlas_trust and indexed:
                self.ctx.say("ports", "netlas-trust: naabu skipped for %d host(s)"
                             % (len(hosts) - len(sweep_hosts)))
            record_hosts = list(sweep_hosts)
            swept = self._naabu(sweep_hosts, spec, xml_prefix) if sweep_hosts else {}
            for h, ps in indexed.items():
                swept[h] = sorted(set(swept.get(h, [])) | set(ps))
            self._record_coverage(record_hosts, orig_spec)
            open_ports = sorted({p for ports in swept.values() for p in ports})
            if open_ports:
                self.ctx.say("ports", "naabu found %d distinct open port(s); "
                                      "nmap -sV on those only" % len(open_ports))
                spec = ",".join(str(p) for p in open_ports)
                hosts = self._resolve_swept_hosts(targets, swept.keys()) or hosts
            else:
                self.ctx.say("ports", "naabu found nothing open")
                return

        if not self.ctx.has("nmap"):
            self.ctx.say("ports", "nmap not installed - falling back to a %d-port sweep"
                         % len(WEB_PORTS))
            self._native_portscan(hosts)
            return

        self.ctx.say("ports", "nmap -sV %s across %d host(s)" % (spec, len(hosts)))
        if self.cfg.resume:
            self._preserve_previous_xml(xml_prefix)
        try:
            results = tools.nmap_scan(hosts, spec, self.tune,
                                      out_dir=self.cfg.out_dir, xml_prefix=xml_prefix)
        except tools.NmapFailed as exc:
            # Never read a failed nmap as "nothing open": that reports the
            # hosts clean. Fall back to the native sweep so the web checks
            # still get their ports.
            self.ctx.say("ports", "nmap failed (%s) - falling back to a %d-port native "
                                  "sweep; see 'assay doctor'" % (exc, len(WEB_PORTS)))
            self._native_portscan(hosts)
            return
        if swept:
            self._reconcile_naabu(swept, results, xml_prefix)
        by_host = {t.host: t for t in targets}
        by_ip = {t.ip: t for t in targets if t.ip}
        found = 0
        for addr, nh in results.items():
            # Address first: it is always the literal thing nmap scanned, so
            # it is the unambiguous match for a target given as a bare IP.
            # Falling back to hostname covers a target given as a hostname
            # whose .ip somehow never got resolved.
            t = by_ip.get(addr) or by_host.get(addr)
            if t is None:
                continue
            t.ports = nh.ports
            t.discovered_hostnames = [n for n in nh.hostnames if n and n != t.host]
            found += len(nh.ports)
            self.store.save_host(t.host, t.ip or "", {
                "ports": [p.__dict__ for p in nh.ports]})
        self.ctx.say("ports", "%d open port(s) across %d host(s)" % (found, len(results)))

    # -- --resume ----------------------------------------------------------
    def _apply_resume(self, targets: list[Target], xml_prefix: str) -> list[Target]:
        """Reuse whatever an earlier nmap already finished under this prefix.

        Returns only the targets still needing a scan. A target this recovers
        has its .ports (and .discovered_hostnames) populated exactly as a
        fresh nmap_scan() result would, and is saved to the Store immediately
        -- if every target is covered, the caller never runs nmap at all.
        """
        by_host = {t.host: t for t in targets}
        by_ip = {t.ip: t for t in targets if t.ip}
        recovered = tools.resumable_nmap_hosts(self.cfg.out_dir, xml_prefix)
        if not recovered:
            self.ctx.say("ports", "--resume: no usable %s.xml from a previous "
                                  "run here, scanning fresh" % xml_prefix)
            return targets

        covered_ids: set[int] = set()   # Target has no __hash__; key on identity
        found = 0
        for addr, nh in recovered.items():
            t = by_ip.get(addr) or by_host.get(addr)
            if t is None:
                continue
            t.ports = nh.ports
            t.discovered_hostnames = [n for n in nh.hostnames if n and n != t.host]
            found += len(nh.ports)
            covered_ids.add(id(t))
            self.store.save_host(t.host, t.ip or "", {
                "ports": [p.__dict__ for p in nh.ports]})
        remaining = [t for t in targets if id(t) not in covered_ids]
        self.ctx.say("ports", "--resume: %d host(s) recovered from a previous "
                              "%s.xml (%d open port(s)); %d still to scan"
                     % (len(covered_ids), xml_prefix, found, len(remaining)))
        return remaining

    def _preserve_previous_xml(self, xml_prefix: str) -> None:
        """About to overwrite <prefix>.xml with only the hosts still left to
        scan; keep the file being replaced rather than losing it.

        --resume merges the DATA (t.ports, the Store) from the old file in
        Python, in _apply_resume, which is correct regardless of what happens
        to the XML on disk. But the raw file is evidence in its own right,
        and the report's raw-XML section and NmapView both read it straight
        off disk under this exact name -- so without this, resuming a scan
        would quietly narrow both of those to only the hosts scanned most
        recently, dropping every host recovered from the earlier file.
        """
        path = tools.nmap_xml_path(self.cfg.out_dir, xml_prefix)
        if not os.path.exists(path):
            return
        dest = tools.nmap_xml_path(self.cfg.out_dir, "%s-previous" % xml_prefix)
        try:
            shutil.copy2(path, dest)
        except OSError as exc:
            self.ctx.say("ports", "--resume: could not preserve the previous "
                                  "%s.xml (%s); it will be overwritten"
                         % (xml_prefix, type(exc).__name__))

    # -- stage 2b: hostnames nmap's reverse DNS resolved -------------------
    def _stage_discover_hostnames(self) -> None:
        """Give a reverse-DNS-resolved hostname the same full scan as any
        other target, and add it to scope.

        A bare-IP target's port scan can still turn up a hostname (nmap
        resolves reverse DNS for every address it scans) - that name was
        discovered by testing an already-in-scope IP, not pulled from an
        unrelated source, so it gets added to scope and a full port scan of
        its own rather than being left as a footnote in the port table. An
        explicit deny rule is still honored: a name that matches one is
        skipped, never force-added.
        """
        candidates = self._hostname_discovery_candidates(self.ctx.targets, self.cfg.scope)
        if not candidates:
            return

        new_targets: list[Target] = []
        for name, ip in sorted(candidates.items()):
            if not self.cfg.scope.allows(name):
                self.cfg.scope.allow.append(name)
            t = Target(raw=name, host=name, ip=ip, resolved=[ip],
                       tags=["reverse-dns"])
            self.ctx.targets.append(t)
            new_targets.append(t)

        names = [t.host for t in new_targets]
        self.ctx.say("recon", "%d hostname(s) resolved via reverse DNS from "
                              "scanned IPs, added to scope: %s"
                     % (len(names), ", ".join(names[:8])
                        + (", ..." if len(names) > 8 else "")))
        self._portscan(new_targets, xml_prefix="nmap-discovered")

    # -- stage 2c: NmapView beautified render -------------------------------
    def _stage_nmapview(self) -> None:
        """Render every nmap XML this run produced into a standalone,
        double-clickable HTML dashboard via NmapView + xsltproc.

        Runs once, after the last nmap invocation (the initial scan and any
        reverse-DNS-discovered follow-up) has written its XML - not from the
        report renderer, which can run repeatedly during a live scan and
        should not repeat this download-and-render every time it does.
        """
        if not self.ctx.has("xsltproc"):
            self.ctx.say("ports", "NmapView render skipped: xsltproc not installed")
            return
        raw_dir = os.path.join(self.cfg.out_dir, "raw")
        candidates = [os.path.join(raw_dir, name) for name, _ in tools.NMAP_XML_FILES]
        xml_paths = [p for p in candidates if os.path.exists(p)]
        if not xml_paths:
            return
        self.ctx.say("ports", "rendering NmapView dashboard from %d nmap XML file(s)"
                     % len(xml_paths))
        out_path = tools.build_nmapview_report(xml_paths, self.cfg.out_dir)
        if out_path:
            self.ctx.say("ports", "NmapView dashboard: %s" % out_path)
        else:
            self.ctx.say("ports", "NmapView render failed - see activity.log")

    @staticmethod
    def _hostname_discovery_candidates(targets: list[Target],
                                       scope: Scope) -> dict[str, str]:
        """Which reverse-DNS-discovered hostnames are new, and what IP each
        came from.

        Only a bare-IP target's discovered_hostnames are eligible - a target
        already given as a hostname has nothing to discover about itself.
        Already-known hosts are skipped (nothing to add), and a name an
        explicit deny rule excludes is skipped too: discovery extends scope,
        it never overrides an exclusion the user set on purpose.
        """
        known = {t.host for t in targets}
        candidates: dict[str, str] = {}
        for t in targets:
            if not t.is_ip or not t.discovered_hostnames:
                continue
            for name in t.discovered_hostnames:
                name = name.strip().lower().rstrip(".")
                if not name or name in known or name in candidates:
                    continue
                if scope.denied(name):
                    continue
                candidates[name] = t.ip or t.host
        return candidates

    @staticmethod
    def _resolve_swept_hosts(targets: list[Target], swept_keys) -> list[str]:
        """Map naabu's result keys back to the target hostnames the rest of
        the engine matches against.

        naabu's JSON keys results by whatever it resolved each host to --
        its own "ip" field in practice; naabu 2.4.0's JSON carries no "host"
        key at all. Handing those keys straight to nmap_scan() as the next
        host list, then matching nmap's results back to Target objects by
        t.host, silently dropped any host whose nmap XML hostname (reverse
        DNS, when it round-trips at all) didn't literally equal the naabu
        key -- e.g. naabu found mta2/mta3/vass.example.com's open ports
        keyed by IP, nothing downstream ever mapped those IPs back to the
        targets, and their entire port lists vanished. Resolve every swept
        key back to the target's own .host up front, so nmap always runs
        against (and results always match against) the same identifiers
        the rest of the engine uses.
        """
        by_host = {t.host: t for t in targets}
        by_ip = {t.ip: t for t in targets if t.ip}
        resolved = set()
        for key in swept_keys:
            t = by_host.get(key) or by_ip.get(key)
            resolved.add(t.host if t else key)
        return sorted(resolved)

    @staticmethod
    def _with_ai_ports(spec: str) -> str:
        """Ensure the AI/ML ports are covered whatever profile is in use."""
        if spec == "all":
            return spec
        extra = ",".join(str(p) for p in AI_PORTS)
        if spec == "top-100":
            return "top-100+" + extra
        if spec == "top-1000":
            return "top-1000+" + extra
        return spec + "," + extra

    def _native_portscan(self, hosts: list[str]) -> None:
        by_host = {t.host: t for t in self.ctx.targets}

        def check(host: str, port: int) -> tuple[str, int] | None:
            try:
                with socket.create_connection((host, port), timeout=3):
                    return host, port
            except OSError:
                return None

        jobs = [(h, p) for h in hosts for p in WEB_PORTS + AI_PORTS]
        with ThreadPoolExecutor(max_workers=self.tune["concurrency"]) as pool:
            for fut in as_completed([pool.submit(check, h, p) for h, p in jobs]):
                res = fut.result()
                if not res:
                    continue
                host, port = res
                t = by_host.get(host)
                if t is not None and not any(x.port == port for x in t.ports):
                    t.ports.append(Port(port=port,
                                        service="https" if port in (443, 8443, 9443) else "http",
                                        tunnel="ssl" if port in (443, 8443, 9443) else ""))

    # -- stage 3: HTTP probe ---------------------------------------------
    def _stage_probe(self) -> None:
        candidates: list[tuple[Target, Port]] = []
        for t in self.ctx.targets:
            for p in t.ports:
                if p.proto != "tcp":
                    continue
                # Probe anything that is not known to speak something else.
                # A site on 7777 with no service banner was previously invisible.
                if p.service and p.service in NON_HTTP_SERVICES:
                    continue
                candidates.append((t, p))
        if not candidates:
            self.ctx.say("probe", "no HTTP candidates found")
            return

        if self.cfg.resume:
            candidates = self._apply_probe_resume(candidates)

        # Gateway-filtering and calibration must run exactly once, however
        # this ends up populating ctx.web - resumed entirely, resumed in
        # part, probed fresh, or (a pre-existing gap this also fixes) found
        # entirely via the httpx fast path below. Two of those three used to
        # return before reaching _filter_gateway() at all, which only ever
        # mutates ctx.web in memory and never touches what is already on
        # disk: a run that skipped it could see gateway noise the Store
        # itself still holds from before filtering ever ran.
        if candidates:
            self.ctx.say("probe", "probing %d host:port candidate(s)" % len(candidates))
            seen: set[str] = {w.key() for w in self.ctx.web}

            used_httpx = False
            # httpx probes far faster than a Python thread pool once there are
            # many candidates. Below that threshold the process spawn costs
            # more than it saves, so the native path stays.
            if self.ctx.has("httpx") and len(candidates) >= 25:
                got = self._probe_via_httpx(candidates, seen)
                if got:
                    self.ctx.say("probe", "httpx: %d live endpoint(s)" % got)
                    used_httpx = True

            if not used_httpx:
                with ThreadPoolExecutor(max_workers=self.tune["concurrency"]) as pool:
                    futures = [pool.submit(self._probe_one, t, p) for t, p in candidates]
                    for fut in as_completed(futures):
                        # as_completed yields in this thread, so the seen-set
                        # below is only ever touched here - no race, unlike
                        # the worker bodies.
                        try:
                            wt = fut.result()
                        except Exception as exc:  # one endpoint must not sink the run
                            self.ctx.say("error", "probe failed: %s" % type(exc).__name__)
                            continue
                        if wt is None or wt.key() in seen:
                            continue
                        seen.add(wt.key())
                        self.ctx.web.append(wt)
                        self.store.save_web_target(wt)

        self._filter_gateway()
        self.ctx.say("probe", "%d live web endpoint(s)" % len(self.ctx.web))

        # Calibrate soft-404 baselines up front; every content check depends on it.
        self._calibrate()

    def _apply_probe_resume(self, candidates: list[tuple[Target, Port]]
                            ) -> list[tuple[Target, Port]]:
        """--resume: reuse whatever the probe stage already confirmed live,
        the same spirit as _apply_resume() reusing a prior nmap.xml.

        Only consults the store when "probe" last ended "completed" (see
        Engine._run_stage): a prior attempt that was skipped, still
        "running" (the process died mid-stage) or never attempted has
        nothing honest to restore from, and falls through to probing
        everything, same as without --resume at all.

        Matched by (host, port), not the full WebTarget.key() - candidates
        here don't know their scheme yet (that's what probing determines),
        so host:port is the identity a prior probe and this run's candidate
        list actually share.
        """
        if self.store.stage_status("probe") != "completed":
            return candidates
        hydrated = self.store.web_targets()
        if not hydrated:
            self.ctx.say("probe", "--resume: no live endpoints recorded from a "
                                  "previous run, probing fresh")
            return candidates
        covered = {(wt.host, wt.port) for wt in hydrated}
        seen = {w.key() for w in self.ctx.web}
        added = 0
        for wt in hydrated:
            if wt.key() in seen:
                continue
            seen.add(wt.key())
            self.ctx.web.append(wt)
            added += 1
        remaining = [(t, p) for t, p in candidates if (t.host, p.port) not in covered]
        self.ctx.say("probe", "--resume: %d endpoint(s) recovered from a previous run; "
                              "%d candidate(s) still to probe"
                     % (added, len(remaining)))
        return remaining

    def _probe_via_httpx(self, candidates, seen: set[str]) -> int:
        targets = ["%s:%d" % (t.host, p.port) for t, p in candidates]
        added = 0
        try:
            stream = tools.httpx_probe(targets, self.tune,
                                       headers=self.cfg.tool_headers() or None)
            for obj in stream:
                url = obj.get("url") or ""
                if not url:
                    continue
                host = obj.get("host") or obj.get("input", "").split(":")[0]
                port = int(obj.get("port") or 0) or (443 if url.startswith("https") else 80)
                scheme = url.split("://", 1)[0]
                wt = WebTarget(
                    url=url, host=host, port=port, scheme=scheme,
                    status=int(obj.get("status_code") or 0),
                    title=(obj.get("title") or "")[:120],
                    server=obj.get("webserver") or "",
                    content_type=(obj.get("content_type") or "").split(";")[0],
                    length=int(obj.get("content_length") or 0),
                    words=int(obj.get("words") or 0),
                    tech=list(obj.get("tech") or []),
                    final_url=obj.get("final_url") or url,
                )
                if obj.get("favicon"):
                    try:
                        wt.favicon_hash = int(obj["favicon"])
                    except (TypeError, ValueError):
                        pass
                if wt.key() in seen:
                    continue
                seen.add(wt.key())
                self.ctx.web.append(wt)
                self.store.save_web_target(wt)
                added += 1
        except Exception as exc:
            # httpx is an optimisation, never a requirement - but say so rather
            # than silently doing the slow thing and looking like a hang.
            self.ctx.say("probe", "httpx failed (%s); using the native probe"
                         % type(exc).__name__)
            return 0
        return added

    def _persist_inventory(self) -> None:
        """Write every host and web endpoint this run holds to the store.

        URL targets (a Burp scope prefix, a pasted URL) skip the port scan
        and are seeded straight into ctx.web, so neither the hosts nor the
        web table ever saw them: the live view said "1 hosts / 1 web
        endpoints" while assay.db - what the report, `assay diff` and
        mission mode read - said nothing was reached at all.
        """
        for t in self.ctx.targets:
            if t.ip or t.ports:
                self.store.save_host(t.host, t.ip or "", {
                    "ports": [p.__dict__ for p in t.ports]})
        for w in self.ctx.web:
            self.store.save_web_target(w)

    def _filter_gateway(self) -> None:
        """Drop endpoints that are only a transparent proxy answering.

        Where all port 80/443 traffic is proxied, every address responds
        whether or not a service exists. Without this a /24 reports as
        hundreds of web endpoints and every content check runs against the
        proxy's own error page.
        """
        asserted = bool(self.cfg.proxied_ports)
        if not self.cfg.detect_gateway:
            return
        if not asserted and len(self.ctx.web) < 5:
            return
        verdict = gateway.detect(self.ctx.web, asserted=asserted)
        if not verdict.detected:
            return
        before = len(self.ctx.web)
        self.ctx.web = gateway.filter_web(self.ctx.web, verdict)
        self.ctx.say(
            "probe",
            "gateway answers identically for %d of %d host(s) (%s) - treating "
            "those as no service. %d real endpoint(s) remain; --no-gateway-filter "
            "to keep them."
            % (verdict.count, before, verdict.signature, len(self.ctx.web)))
        self.journal.note(
            "gateway default response detected (%s) across %d hosts: %s"
            % (verdict.signature, verdict.count, ", ".join(verdict.members[:30])))

    def _calibrate(self) -> None:
        origins = sorted({origin_of(w.base_url)
                          for w in self.ctx.web})
        self.ctx.say("probe", "calibrating %d baseline(s)" % len(origins))
        with ThreadPoolExecutor(max_workers=min(6, self.tune["concurrency"])) as pool:
            list(pool.map(self.ctx.baseline_for, origins))

    def _probe_one(self, t: Target, p: Port) -> WebTarget | None:
        schemes = ("https", "http") if (p.is_tls or p.port in (443, 8443, 9443)) \
            else ("http", "https")
        for scheme in schemes:
            url = "%s://%s:%d/" % (scheme, t.host, p.port)
            r = self.http.get(url, allow_redirects=True)
            if not r.ok:
                continue
            wt = WebTarget(
                url=url, host=t.host, port=p.port, scheme=scheme,
                status=r.status, title=r.title, server=r.header("Server"),
                content_type=r.content_type, length=len(r.body),
                words=len(r.body.split()), headers=dict(r.headers),
                body_sample=r.body[:4000], final_url=r.url or url,
                redirect_chain=r.history,
            )
            live, why = gateway.looks_live(r.status, r.body)
            if not live:
                # self.journal, not ctx.journal: Context has no journal field,
                # so this raised AttributeError out of the worker and through
                # the unguarded fut.result() in _stage_probe, killing the run
                # on the first proxy-with-no-backend the native path probed.
                self.journal.note("%s: not a service (%s)" % (url, why))
                continue
            wt.tech = self._fingerprint(r.body[:200000], r.headers)
            return wt
        return None

    @staticmethod
    def _fingerprint(body: str, headers: dict[str, str]) -> list[str]:
        blob = body + "\n" + "\n".join("%s: %s" % kv for kv in headers.items())
        tech = [name for name, pattern in TECH_SIGNATURES
                if re.search(pattern, blob, re.I)]
        server = headers.get("Server") or headers.get("server")
        if server:
            tech.append(server.split("/")[0].strip())
        powered = headers.get("X-Powered-By") or headers.get("x-powered-by")
        if powered:
            tech.append(powered.split("/")[0].strip())
        seen: list[str] = []
        for x in tech:
            if x and x not in seen:
                seen.append(x)
        return seen

    # -- stage 4: URL + parameter sourcing --------------------------------
    def _stage_urls(self) -> None:
        """Assemble injection points from crawl, archives, JS and arjun.

        Each source is independent and additive; a missing tool costs reach but
        never breaks the stage.
        """
        if not self.ctx.web:
            return
        cap = self.cfg.opts.get("max_urls_per_host", 60)
        raw: dict[str, list[str]] = {}

        def add(origin: str, found: Iterable[str]) -> int:
            bucket = raw.setdefault(origin, [])
            n = 0
            for u in found:
                bucket.append(u)
                n += 1
            return n

        origins = [origin_of(w.base_url)
                   for w in self.ctx.web]

        # 0. seeds from a logged-in capture ----------------------------------
        # First, so the per-host cap keeps them: they are the pages a crawl
        # from / would never reach.
        seeds = self._seed_urls()
        for origin, found in seeds.items():
            add(origin, found)

        # 1. crawl -----------------------------------------------------------
        if self.cfg.opts.get("crawl"):
            self._source_crawl(add, cap,
                               extra=[u for v in seeds.values() for u in v])

        # 2. historical archives (third-party; opt-in) ------------------------
        if self.cfg.passive:
            self._source_historical(add, cap)
        elif tools.have("gau") or tools.have("waybackurls"):
            self.ctx.say("urls", "historical archives available but skipped "
                                 "(third-party lookup; enable with --passive)")

        # 3. javascript ------------------------------------------------------
        self._source_javascript(add)

        # Collapse to distinct (path, parameter-set) shapes before spending
        # any further budget on them.
        avoided = 0
        for origin in set(origins):
            kept = []
            for u in raw.get(origin, []):
                if self.cfg.avoids(u):
                    avoided += 1
                else:
                    kept.append(u)
            self.ctx.urls[origin] = urlsrc.dedupe_by_shape(kept, cap)
        if avoided:
            self.ctx.say("urls", "%d URL(s) dropped by the avoid list" % avoided)

        # 4. parameter discovery on what survived ----------------------------
        if self.cfg.opts.get("param_discovery") and self.ctx.has("arjun"):
            self._source_params()

        total = sum(len(v) for v in self.ctx.urls.values())
        withp = sum(1 for v in self.ctx.urls.values() for u in v if "?" in u)
        self.ctx.say("urls", "%d injection point(s), %d carrying parameters"
                     % (total, withp))

    def _seed_urls(self) -> dict[str, list[str]]:
        """--seed captures, grouped under the web target origin they belong to.

        A capture is full of third-party hosts (analytics, CDNs, SSO) and of
        hosts this run is not scanning; only URLs on a live web target are
        kept, and the rest are counted so the operator knows to add them.
        """
        if not self.cfg.seeds:
            return {}

        def key(url: str):
            p = urlsplit(url)
            try:
                port = p.port
            except ValueError:
                return None
            scheme = (p.scheme or "").lower()
            return (scheme, (p.hostname or "").lower(),
                    port or {"http": 80, "https": 443}.get(scheme))

        by_key = {key(w.base_url): origin_of(w.base_url) for w in self.ctx.web}
        out: dict[str, list[str]] = {}
        other_hosts: set[str] = set()
        total = avoided = 0
        for path in self.cfg.seeds:
            found, dropped = seed_urls(path)
            skipped = ", ".join("%d %s" % (n, why) for why, n in dropped.items() if n)
            self.ctx.say("urls", "seed %s: %d URL(s)%s"
                         % (os.path.basename(path), len(found),
                            " (dropped %s)" % skipped if skipped else ""))
            for u in found:
                origin = by_key.get(key(u))
                if origin is None:
                    host = urlsplit(u).hostname or ""
                    if self.cfg.scope.allows(host):
                        other_hosts.add(host)
                    continue
                if self.cfg.avoids(u):
                    avoided += 1
                    continue
                out.setdefault(origin, []).append(u)
                total += 1
        self.ctx.say("urls", "%d seed URL(s) on %d web target(s)%s"
                     % (total, len(out),
                        ", %d on the avoid list" % avoided if avoided else ""))
        if other_hosts:
            self.ctx.say("urls", "seeds also cover in-scope host(s) this run is "
                                 "not scanning: %s - add them as targets"
                         % ", ".join(sorted(other_hosts)[:5]))
        return out

    def _source_crawl(self, add, cap: int, extra: list[str] | None = None) -> None:
        targets = [w.base_url for w in self.ctx.web]
        # Seeds are start points too: katana crawls outward from each, which
        # is how it reaches the rest of a logged-in area.
        starts = list(dict.fromkeys(targets + list(extra or [])))
        if self.ctx.has("katana"):
            self.ctx.say("urls", "katana over %d endpoint(s)%s"
                         % (len(targets), " + %d seed(s)" % (len(starts) - len(targets))
                            if len(starts) > len(targets) else ""))
            results = tools.katana_crawl(starts, depth=2, tune=self.tune,
                                         max_urls=cap * max(1, len(targets)),
                                         headers=self.cfg.tool_headers(),
                                         avoid=self._katana_avoid(),
                                         allow_host=self.cfg.scope.allows)
            n = 0
            for obj in results:
                u = (obj.get("request") or {}).get("endpoint") or obj.get("endpoint")
                if u:
                    n += add(origin_of(u), [u])
            self.ctx.say("urls", "crawl: %d URL(s)" % n)
        else:
            self.ctx.say("urls", "katana not installed - native link pass")
            self._native_crawl(add, cap)

    def _source_historical(self, add, cap: int) -> None:
        hosts = sorted({w.host for w in self.ctx.web})
        found = 0
        for host in hosts:
            got, via = urlsrc.historical(host, cap * 4)
            if not via:
                self.ctx.say("urls", "no archive tool installed (gau/waybackurls)")
                return
            for u in got:
                if urlsplit(u).hostname == host:
                    found += add(origin_of(u), [u])
        self.ctx.say("urls", "historical: %d URL(s)" % found)

    def _source_javascript(self, add) -> None:
        script_re = re.compile(r"""<script[^>]+src=["']?([^"'\s>]+)""", re.I)
        found = leads = 0
        budget = 8 if self.cfg.profile == "quick" else (
            20 if self.cfg.profile == "standard" else 50)
        for w in self.ctx.web:
            base = w.base_url
            origin = origin_of(base)
            scripts = [urljoin(base, src) for src in
                       script_re.findall(w.body_sample or "")]
            r = self.http.get(base)
            if r.ok:
                scripts += [urljoin(r.url, src) for src in
                            script_re.findall(r.body[:400000])]
            seen_js: set[str] = set()
            for js_url in scripts:
                if js_url in seen_js or js_url.startswith("data:"):
                    continue
                seen_js.add(js_url)
                if len(seen_js) > budget:
                    break
                jr = self.http.get(js_url)
                if not jr.ok or jr.status != 200:
                    continue
                local, foreign = urlsrc.extract_from_js(
                    jr.body[:600000], js_url, w.host)
                found += add(origin, local)
                leads += len(foreign)
        self.ctx.say("urls", "javascript: %d endpoint(s), %d foreign host lead(s)"
                     % (found, leads))

    def _source_params(self) -> None:
        """Ask arjun for parameters no page ever emits.

        Each call can take minutes (arjun_params has a 300s timeout), and this
        used to run every (origin, url) pair one at a time with no progress
        output in between -- on a large target list that reads as a frozen
        dashboard for tens of minutes even though it is working. Run the
        calls concurrently and report as they land.
        """
        budget = 4 if self.cfg.profile == "standard" else 12
        tasks: list[tuple[str, str]] = []
        for origin, bucket in self.ctx.urls.items():
            # Prefer parameterless URLs - those are the ones a crawl cannot help.
            for u in [b for b in bucket if "?" not in b][:budget]:
                tasks.append((origin, u))
        if not tasks:
            return
        self.ctx.say("urls", "arjun: checking %d endpoint(s) for hidden params"
                     % len(tasks))
        enriched = done = 0
        with ThreadPoolExecutor(max_workers=min(6, self.tune["concurrency"])) as pool:
            futs = {pool.submit(tools.arjun_params, u, self.tune): (origin, u)
                    for origin, u in tasks}
            for fut in as_completed(futs):
                origin, u = futs[fut]
                done += 1
                if done % 10 == 0 or done == len(tasks):
                    self.ctx.say("urls", "arjun: %d/%d checked" % (done, len(tasks)))
                try:
                    names = fut.result()
                except Exception:
                    continue
                if not names:
                    continue
                bucket = self.ctx.urls[origin]
                try:
                    idx = bucket.index(u)
                except ValueError:
                    continue
                bucket[idx] = urlsrc.with_params(u, names[:8])
                enriched += 1
        if enriched:
            self.ctx.say("urls", "arjun: enriched %d endpoint(s) with hidden params"
                         % enriched)

    def _native_crawl(self, add, cap: int) -> None:
        link_re = re.compile(r"""(?:href|src|action)=["']([^"'#>]+)""", re.I)
        for w in self.ctx.web:
            base = w.base_url
            origin = origin_of(base)
            r = self.http.get(base)
            if not r.ok:
                continue
            found = []
            for href in link_re.findall(r.body[:300000]):
                if href.startswith(("mailto:", "javascript:", "tel:", "data:")):
                    continue
                full = urljoin(base, href)
                if urlsplit(full).hostname == w.host:
                    found.append(full)
            add(origin, found[:cap])

    # -- stage 5+: modules ------------------------------------------------
    def _stage_modules(self, stage: str) -> None:
        from assay.modules import modules_for_stage

        mods = [m for m in modules_for_stage(stage) if m.applicable(self.ctx)]
        if not mods:
            return
        self.ctx.say(stage, "running %s" % ", ".join(m.name for m in mods))

        jobs: list[tuple] = []
        for m in mods:
            if m.scope == "web":
                jobs += [(m, "web", w) for w in self.ctx.web]
            elif m.scope == "host":
                jobs += [(m, "host", t) for t in self.ctx.targets if t.ports]
            else:
                jobs.append((m, "global", None))
        if not jobs:
            return

        done = 0
        with ThreadPoolExecutor(max_workers=self.tune["concurrency"]) as pool:
            futures = {pool.submit(self._run_module, m, kind, subject): (m, subject)
                       for m, kind, subject in jobs}
            for fut in as_completed(futures):
                m, subject = futures[fut]
                done += 1
                try:
                    for f in fut.result():
                        self.ctx.emit(f)
                except Exception as exc:                 # one module must not sink the run
                    self.ctx.say("error", "%s failed on %s: %s"
                                 % (m.name, getattr(subject, "url",
                                                    getattr(subject, "host", "-")),
                                    type(exc).__name__))
                self.ctx.say(stage, "%d/%d" % (done, len(jobs)), advance=1)

    def _run_module(self, module, kind: str, subject) -> list[Finding]:
        # Every job for this stage was already submitted to the pool before
        # _stage_modules() started draining it (as_completed doesn't support
        # cancelling a future that hasn't started yet), so this is the one
        # place a worker thread that is about to pick up NEW work - as
        # opposed to one already mid-call, which the tools.SKIP checks inside
        # run()/stream_lines() themselves handle - can decline it instead.
        # Content discovery (ffuf, one call per web target) is exactly the
        # shape of module this matters for: skip stops the SIXTIETH ffuf
        # call from ever starting, not just the one already running.
        tools.wait_while_paused()
        if tools.SKIP.is_set():
            return []
        if kind == "web":
            return module.run_web(self.ctx, subject)
        if kind == "host":
            return module.run_host(self.ctx, subject)
        return module.run_global(self.ctx)

    def _stage_correlate(self) -> None:
        """Reason over the whole finding set once every check has run."""
        findings = self.store.findings()
        if not findings:
            return

        prevalent = correlate.environmental(findings)
        if prevalent:
            n = correlate.apply_prevalence(findings, prevalent)
            for f in findings:
                if "environmental" in f.tags:
                    self.store.update_finding_score(f.fingerprint(), f.score,
                                                    f.triage, f.tags, f.notes)
            self.ctx.say("correlate",
                         "%d finding(s) across %d title(s) are present on most "
                         "hosts - ranked down as environmental"
                         % (n, len(prevalent)))

        found = correlate.chains(findings)
        if found:
            self.store.save_chains([c.as_dict() for c in found], source="assay")
            self.ctx.say("correlate", "%d attack chain(s): %s"
                         % (len(found), "; ".join(c.name for c in found[:3])))

    def _katana_avoid(self) -> str | None:
        """The avoid list as a katana -cos regex.

        katana matches it against the whole URL, so it is anchored past the
        host: unanchored, "log-off" matched catalog-offers.example.com and
        excluded every page on it.
        """
        rx = self.cfg.avoid_regex()
        if rx is None:
            return None
        return r"(?i)^[a-z][a-z0-9+.-]*://[^/?#]*[/?].*(?:%s)" % rx.pattern

    # -- summary ----------------------------------------------------------
    def assets(self) -> dict:
        tech: set[str] = set()
        services: set[str] = set()
        for w in self.ctx.web:
            tech.update(w.tech)
        for t in self.ctx.targets:
            for p in t.ports:
                if p.service:
                    services.add(p.service)
        return {"hosts": len(self.ctx.targets), "web": len(self.ctx.web),
                "tech": sorted(tech), "services": sorted(services),
                "requests": self.http.attempts,
                "failed": self.http.failures,
                "throttled": self.http.throttle_events,
                "duration": round(time.time() - self.started, 1)}
