"""Mission scope (katana held to the target) and the full mission write-up."""

import json
import re
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from assay import entry, mission, tools


class KatanaScopeTests(unittest.TestCase):
    def test_scope_regex_only_matches_the_exact_host(self):
        rx = re.compile(tools.katana_scope_regex(["app.example.com"]))
        for ok in ("https://app.example.com/", "http://app.example.com:8080/a?b=1",
                   "https://APP.example.com", "https://app.example.com?x"):
            self.assertTrue(rx.search(ok), ok)
        for bad in ("https://admin.example.com/", "https://example.com/",
                    "https://app.example.com.evil.test/", "https://evil.test/?u=https://app.example.com/",
                    "https://www.google.com/", "http://app-example.com/"):
            self.assertFalse(rx.search(bad), bad)

    def test_scope_regex_none_without_hosts(self):
        self.assertIsNone(tools.katana_scope_regex(["", None]))

    def _crawl(self, emitted, **kw):
        seen = {}

        def fake(cmd, timeout=900.0, ledger=True):
            seen["cmd"] = cmd
            return iter([{"request": {"endpoint": u}} for u in emitted])

        with mock.patch.object(tools, "stream_json", fake):
            got = tools.katana_crawl(["https://app.example.com/"], 2, {}, 100, **kw)
        return seen.get("cmd"), [o["request"]["endpoint"] for o in got]

    def test_crawl_passes_hard_scope_flags(self):
        cmd, _ = self._crawl([])
        self.assertEqual(cmd[cmd.index("-fs") + 1], "fqdn")
        self.assertIn("app\\.example\\.com", cmd[cmd.index("-cs") + 1])
        self.assertIn("-ct", cmd)
        self.assertNotIn("-jc", cmd)
        self.assertNotIn("-do", cmd)

    def test_crawl_drops_out_of_scope_output(self):
        _, urls = self._crawl(["https://app.example.com/a", "https://www.google.com/",
                               "http://admin.example.com/", "https://app.example.com:8443/b"])
        self.assertEqual(urls, ["https://app.example.com/a", "https://app.example.com:8443/b"])

    def test_crawl_refuses_start_urls_the_scope_rejects(self):
        cmd, urls = self._crawl(["https://app.example.com/a"],
                                allow_host=lambda h: h == "other.example.com")
        self.assertIsNone(cmd)
        self.assertEqual(urls, [])

    def test_mission_spider_no_longer_uses_unscoped_js_crawl(self):
        seen = {}

        def fake_crawl(urls, depth, tune, max_urls, **kw):
            seen.update(kw, urls=urls)
            return [{"request": {"endpoint": "https://app.example.com/x"}},
                    {"request": {"endpoint": "https://cdn.other.test/x.js"}}]

        with mock.patch.object(tools, "have", lambda n: True), \
                mock.patch.object(tools, "katana_crawl", fake_crawl):
            rows = mission.katana_spider("https://app.example.com/")
        self.assertEqual([r["url"] for r in rows], ["https://app.example.com/x"])
        self.assertEqual(seen["scope_hosts"], ["app.example.com"])

    def test_mission_spider_skips_out_of_scope_origin(self):
        from assay.config import Scope
        sc = mission.ScanScope(Scope(allow=["app.example.com"]))
        with mock.patch.object(tools, "have", lambda n: True), \
                mock.patch.object(tools, "katana_crawl") as kc:
            self.assertEqual(mission.katana_spider("https://admin.example.com/", ctx=sc), [])
            kc.assert_not_called()


class ScanScopeTests(unittest.TestCase):
    def test_rebuilt_from_scan_arguments(self):
        sc = mission.scan_scope(["app.example.com", "--no-prompt", "--cookie", "s=1",
                                 "--avoid", "signout"])
        self.assertTrue(sc.allows("app.example.com"))
        self.assertFalse(sc.allows("admin.example.com"))
        self.assertFalse(sc.allows("www.google.com"))
        self.assertTrue(sc.avoids("https://app.example.com/signout"))
        self.assertEqual(sc.headers.get("Cookie"), "s=1")

    def test_falls_back_to_run_targets(self):
        sc = mission.scan_scope(["--definitely-not-a-flag"], ["app.example.com"])
        self.assertTrue(sc.allows("app.example.com"))
        self.assertFalse(sc.allows("evil.test"))


class ScreenshotScopeTests(unittest.TestCase):
    def test_third_party_hosts_do_not_resolve(self):
        self.assertEqual(mission.resolver_rules("https://app.example.com/"),
                         "MAP * ~NOTFOUND, EXCLUDE app.example.com")

    def test_associated_domain_pinned_to_in_scope_ip(self):
        self.assertEqual(mission.resolver_rules("https://o.test/", ("o.test", "1.2.3.4")),
                         "MAP o.test 1.2.3.4, MAP * ~NOTFOUND")


class OriginScopeTests(unittest.TestCase):
    def test_origin_regex_pins_the_port(self):
        rx = re.compile(tools.katana_origin_regex(["http://app.example.com:8080/"]))
        self.assertTrue(rx.search("http://app.example.com:8080/a"))
        self.assertFalse(rx.search("http://app.example.com:8081/other-port"))
        self.assertFalse(rx.search("https://app.example.com:8443/tls"))
        self.assertFalse(rx.search("http://app.example.com/"))

    def test_default_port_may_be_omitted(self):
        rx = re.compile(tools.katana_origin_regex(["https://app.example.com/"]))
        self.assertTrue(rx.search("https://app.example.com/x"))
        self.assertTrue(rx.search("https://app.example.com:443/x"))
        self.assertFalse(rx.search("http://app.example.com/x"))

    def test_mission_spider_stays_on_the_origin(self):
        seen = {}

        def fake_crawl(urls, depth, tune, max_urls, **kw):
            seen.update(kw)
            return [{"request": {"endpoint": "http://app.example.com:8080/a"}},
                    {"request": {"endpoint": "http://app.example.com:8081/other-port"}}]

        with mock.patch.object(tools, "have", lambda n: True), \
                mock.patch.object(tools, "katana_crawl", fake_crawl):
            rows = mission.katana_spider("http://app.example.com:8080/")
        self.assertTrue(seen["same_origin"])
        self.assertEqual([r["url"] for r in rows], ["http://app.example.com:8080/a"])

    def test_crawl_passes_match_regex(self):
        seen = {}

        def fake(cmd, timeout=900.0, ledger=True):
            seen["cmd"] = cmd
            return iter(())
        with mock.patch.object(tools, "stream_json", fake):
            tools.katana_crawl(["http://a.example.com:8080/"], 2, {}, 10, same_origin=True)
        cmd = seen["cmd"]
        self.assertEqual(cmd[cmd.index("-mr") + 1], cmd[cmd.index("-cs") + 1])
        self.assertIn(":8080", cmd[cmd.index("-cs") + 1])


class GapTests(unittest.TestCase):
    def test_broken_nuclei_fails_the_mission(self):
        gaps = mission.scanner_gaps([{"tool": "nuclei", "state": "broke"}])
        v = mission.decide([], 1, 1, gaps=gaps)
        self.assertFalse(v.passed)
        self.assertIn("nuclei", v.reasons[0])

    def test_nuclei_ok_is_no_gap(self):
        self.assertEqual(mission.scanner_gaps([{"tool": "nuclei", "state": "ok"}]), [])

    def test_ips_resolved_from_web_when_hosts_table_empty(self):
        db = {"web": [{"url": "http://app.example.com:8080/"}], "hosts": [],
              "run_targets": ["app.example.com"], "findings": []}
        with mock.patch.object(mission, "resolve", lambda n: "192.0.2.2"):
            self.assertEqual(mission.plan(db)["ips"], {"192.0.2.2": [8080]})


class SwitchTests(unittest.TestCase):
    def test_scan_mission_switch_dispatches(self):
        with mock.patch.object(mission, "main", return_value=0) as m:
            self.assertEqual(entry.main(["scan", "app.example.com", "--mission", "-p", "quick"]), 0)
            m.assert_called_once_with(["app.example.com", "-p", "quick"])

    def test_short_out_and_codename_are_honoured(self):
        ns, scan = mission.split_args(["x.example.com", "-o", "o2", "--codename", "lab"])
        self.assertEqual((ns.out, ns.name), ("o2", "lab"))
        self.assertEqual(scan[-4:], ["--out", "o2", "-n", "lab"])

    def test_flat_output_folder_is_found(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "assay.db").write_text("")
            self.assertEqual(mission.find_folder(Path(d), ""), Path(d))


def make_db(path: Path, findings=()):
    c = sqlite3.connect(str(path))
    c.executescript("""
CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started REAL, finished REAL, profile TEXT, targets TEXT, args TEXT);
CREATE TABLE findings (fid TEXT, title TEXT, target TEXT, triage TEXT, status TEXT, severity TEXT,
 confidence TEXT, module TEXT, detail TEXT, tags TEXT, refs TEXT, evidence TEXT, score REAL);
CREATE TABLE hosts (host TEXT, ip TEXT, data TEXT);
CREATE TABLE web (url TEXT, host TEXT, port INTEGER, status INTEGER, title TEXT);
CREATE TABLE tool_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, stage TEXT, tool TEXT,
 argv TEXT, rc INTEGER, state TEXT, duration REAL, bytes_out INTEGER, output TEXT, started REAL);""")
    c.execute("INSERT INTO runs (targets) VALUES (?)", (json.dumps(["app.example.com"]),))
    c.execute("INSERT INTO hosts VALUES ('app.example.com','192.0.2.10',?)",
              (json.dumps({"ports": [{"port": 443, "state": "open"}]}),))
    c.execute("INSERT INTO web VALUES ('https://app.example.com/','app.example.com',443,200,'Home')")
    c.execute("INSERT INTO tool_runs (tool, rc) VALUES ('nuclei', 0)")
    for f in findings:
        c.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", f)
    c.commit()
    c.close()


class FullMissionTests(unittest.TestCase):
    """mission() end to end on a recorded scan, with the network stubbed."""

    def run_mission(self, findings=(), assoc=None, reachable=True, empty_inventory=False,
                    target="app.example.com"):
        d = tempfile.mkdtemp()
        out = Path(d)
        (out / "lab").mkdir()
        make_db(out / "lab" / "assay.db", findings)
        if empty_inventory:
            # What a Burp-scope URL target used to leave behind: findings
            # but no hosts and no web rows.
            c = sqlite3.connect(str(out / "lab" / "assay.db"))
            c.executescript("DELETE FROM hosts; DELETE FROM web;")
            c.commit()
            c.close()
        assoc = assoc or {}
        seen = {}

        def fake_shot(url, dest, resolve_to=None, timeout=45, height=768):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"\x89PNG\r\n\x1a\nfake")
            return True

        def fake_reach(origins, sc):
            rows = [{"origin": o, "host": "app.example.com", "ip": "192.0.2.10",
                     "status": 200 if reachable else 0, "reachable": reachable}
                    for o in origins if o.startswith("https")]
            return rows, [("curl -skI %s" % r["origin"], "HTTP/2 200") for r in rows]

        def fake_scan(args):
            seen["scan_args"] = args
            return ""

        probes = [{"domain": n[0], "scheme": "https", "port": 443, "status": 200,
                   "title": "Other", "ip": "192.0.2.10"} for n in assoc.values()]
        with mock.patch.object(mission, "chrome_bin", lambda: "/usr/bin/chromium"), \
                mock.patch.object(mission, "screenshot", fake_shot), \
                mock.patch.object(mission, "check_reachable", fake_reach), \
                mock.patch.object(mission, "run_scan", fake_scan), \
                mock.patch.object(mission, "katana_spider",
                                  lambda o, timeout=180, ctx=None: [
                                      {"url": o + "a", "status": 200, "source": "katana", "depth": 1}]), \
                mock.patch.object(mission, "port_sweep",
                                  lambda ip, ports: ([443], ("nmap -p 443 %s" % ip, "443/tcp open"))), \
                mock.patch.object(mission, "cert_names", lambda ip, p: [n for v in assoc.values() for n in v]), \
                mock.patch.object(mission, "probe_associated", lambda ip, dom, ports: probes), \
                mock.patch.object(mission, "host_header_probe",
                                  lambda ip, d, p, s: ("curl --resolve %s" % d, "HTTP/1.1 200")), \
                mock.patch.object(mission, "enum_subdomains",
                                  lambda apex, extra=(), subfinder=True: ["app.example.com", "dev.example.com"]), \
                mock.patch.object(mission.socket, "gethostbyaddr", side_effect=OSError), \
                mock.patch.object(tools, "have", lambda n: n == "katana"):
            v = mission.mission([target, "--no-prompt", "--out", str(out), "-n", "lab"],
                                out, "lab", screens=True, skip_scan=False)
        self.scan_args = seen.get("scan_args")
        return v, out / "lab", out / "mission-lab.zip"

    def test_flow_order_and_template(self):
        v, folder, z = self.run_mission(assoc={"other-brand.test": ["other-brand.test"]})
        self.assertTrue(v.passed, v.reasons)
        md = (folder / "mission-writeup.md").read_text()
        for want in ("Testing Methodology", "Assets tested:", "Tools used:", "Steps:",
                     "Conclusion", "Result: no vulnerabilities were discovered",
                     "Testing conducted:", "Screenshot 1", "katana", "other-brand.test"):
            self.assertIn(want, md)
        # Spider, then the scanner, then the other-domain check.
        self.assertLess(md.index("Spidered the target"), md.index("Ran the vulnerability scanner"))
        self.assertLess(md.index("Ran the vulnerability scanner"), md.index("other base domains"))
        # The scan was seeded with the spider's URLs.
        self.assertIn("--seed", self.scan_args)
        har = json.loads(Path(self.scan_args[self.scan_args.index("--seed") + 1]).name and
                         (folder / "spider-seed.har").read_text())
        self.assertEqual(har["log"]["entries"][0]["request"]["url"], "https://app.example.com/a")
        shots = sorted(p.name for p in (folder / "screens").glob("*.png"))
        self.assertTrue(shots[0].startswith("01-"))
        self.assertTrue(any("other-base-domain" in s for s in shots))
        names = zipfile.ZipFile(z).namelist()
        for want in ("mission-writeup.html", "spider-report.txt", "scanner-report.txt",
                     "subdomains.txt", "conclusion.md"):
            self.assertIn(want, names)

    def test_every_capture_shows_the_command(self):
        _, folder, _ = self.run_mission(assoc={"other-brand.test": ["other-brand.test"]})
        pages = list((folder / "evidence").glob("*.html"))
        self.assertTrue(pages)
        for p in pages:
            self.assertIn('class="cmd">$ ', p.read_text(), p.name)

    def test_reachable_target_with_empty_inventory_is_not_a_scan_gap(self):
        v, _, _ = self.run_mission(empty_inventory=True)
        self.assertTrue(v.passed, v.reasons)

    def test_unreachable_target_with_empty_inventory_is_a_gap(self):
        v, _, _ = self.run_mission(empty_inventory=True, reachable=False)
        self.assertFalse(v.passed)
        self.assertTrue(any("no hosts or web endpoints" in r for r in v.reasons))

    def test_fail_goes_to_vuln_queue(self):
        f = ("f1", "SQL injection in id", "https://app.example.com/?id=1", "CHASE", "new", "high",
             "confirmed", "web_sqli", "boolean-based", "[]", "[]", "[]", 9.0)
        v, folder, _ = self.run_mission(findings=[f])
        self.assertFalse(v.passed)
        self.assertIn("SQL injection", (folder / "vuln-queue.md").read_text())
        md = (folder / "mission-writeup.md").read_text()
        self.assertIn("Result: the asset is vulnerable", md)

    def test_counts_match_the_report(self):
        """One source of truth: the scanner report and the write-up count the
        same findings the scan's own report does."""
        from assay.store import Store
        fs = [("f%d" % i, "Finding %d" % i, "https://app.example.com/", t, st, "low", "firm",
               "web_headers", "", "[]", "[]", "[]", 1.0)
              for i, (t, st) in enumerate([("NOTE", "new"), ("LOOK", "false-positive"),
                                           ("NOTE", "new")])]
        _, folder, _ = self.run_mission(findings=fs)
        st = Store(str(folder / "assay.db"))
        try:
            report_total = st.counts()["total"]
        finally:
            st.close()
        rep = json.loads((folder / "scanner-report.json").read_text())
        n = rep["count"] if "count" in rep else len(rep.get("findings", rep))
        self.assertEqual(n, report_total)
        self.assertIn("%d findings recorded" % report_total,
                      (folder / "mission-writeup.md").read_text())


if __name__ == "__main__":
    unittest.main()


class InventoryPersistTests(unittest.TestCase):
    def test_url_targets_reach_the_store(self):
        """A Burp-scope prefix becomes a URL target that skips the port scan;
        its host and web endpoint must still be written to assay.db."""
        from types import SimpleNamespace

        from assay.engine import Engine
        from assay.models import Target, WebTarget
        saved = {"hosts": [], "web": []}
        store = SimpleNamespace(
            save_host=lambda h, ip, data: saved["hosts"].append((h, ip)),
            save_web_target=lambda w: saved["web"].append(w.url))
        t = Target(raw="http://app.example.com:8080/", host="app.example.com", kind="url")
        t.ip = "192.0.2.10"
        w = WebTarget(url="http://app.example.com:8080/", host="app.example.com", port=8080,
                      scheme="http")
        eng = SimpleNamespace(store=store, ctx=SimpleNamespace(targets=[t], web=[w]))
        Engine._persist_inventory(eng)
        self.assertEqual(saved["hosts"], [("app.example.com", "192.0.2.10")])
        self.assertEqual(saved["web"], ["http://app.example.com:8080/"])


class CodenamePromptTests(unittest.TestCase):
    """The mission asks for the codename first, before reachability or the
    spider, and hands the answer to the scan as -n."""

    def _run(self, argv, answer="lab-op", tty=True):
        seen = {}

        def fake_mission(scan_args, out, name, screens, skip):
            seen.update(scan_args=scan_args, name=name)
            return mission.Verdict(result="PASS")

        with mock.patch.object(mission, "mission", side_effect=fake_mission), \
             mock.patch("sys.stdin.isatty", return_value=tty), \
             mock.patch("sys.stdout.isatty", return_value=tty), \
             mock.patch("assay.cli._ask_codename", return_value=answer) as ask, \
             mock.patch.object(mission, "ask_start_menu", side_effect=lambda ns, a: a):
            mission.main(argv)
        return seen, ask

    def test_asks_when_no_codename_given(self):
        seen, ask = self._run(["app.example.com"])
        ask.assert_called_once()
        self.assertEqual(seen["name"], "lab-op")
        self.assertEqual(seen["scan_args"][-2:], ["-n", "lab-op"])

    def test_flag_skips_the_question(self):
        seen, ask = self._run(["app.example.com", "-n", "given"])
        ask.assert_not_called()
        self.assertEqual(seen["name"], "given")

    def test_no_terminal_or_quiet_skips_the_question(self):
        for argv, tty in ((["app.example.com"], False), (["app.example.com", "-q"], True)):
            seen, ask = self._run(argv, tty=tty)
            ask.assert_not_called()
            self.assertEqual(seen["name"], "")
            self.assertNotIn("-n", seen["scan_args"])

    def test_enter_keeps_the_derived_name(self):
        from assay.config import Config
        seen, _ = self._run(["app.example.com"], answer="")
        derived = Config.slug_for(["app.example.com"])
        self.assertEqual(seen["name"], derived)
        self.assertEqual(seen["scan_args"][-2:], ["-n", derived])


class StartMenuTests(unittest.TestCase):
    """Every question is asked at the start, before the mission runs anything,
    and the scan it starts later asks nothing."""

    def _menu(self, argv, answers, tty=True):
        from assay import cli
        ns, scan_args = mission.split_args(argv)
        asked: list[str] = []
        replies = iter(answers)

        def fake_input(q):
            asked.append(q)
            return next(replies, "")

        with mock.patch("sys.stdin.isatty", return_value=tty), \
             mock.patch("sys.stdout.isatty", return_value=tty), \
             mock.patch.object(cli.console, "input", side_effect=fake_input), \
             mock.patch.object(cli.console, "print"), \
             mock.patch("assay.netlas.prompt_for_key"):
            out = mission.ask_start_menu(ns, scan_args)
        return ns, out, asked

    def test_every_question_shows_its_default(self):
        _, _, asked = self._menu(["app.example.com"], [])
        self.assertGreater(len(asked), 4)
        for q in asked:
            self.assertIn("[default:", q, q)

    def test_answers_become_scan_flags_and_the_scan_asks_nothing(self):
        from assay import cli
        # screenshots: no, depth: deep, then Enter for everything else
        ns, out, _ = self._menu(["app.example.com"], ["n", "deep"])
        self.assertTrue(ns.no_screens)
        self.assertIn("--no-prompt", out)
        self.assertEqual(out[out.index("--profile") + 1], "deep")
        args = cli.build_parser().parse_args(["scan"] + out)
        self.assertTrue(args.no_prompt)
        self.assertEqual(args.profile, "deep")

    def test_defaults_match_a_scan_with_no_questions(self):
        from assay import cli
        _, out, _ = self._menu(["app.example.com"], [])
        args = cli.build_parser().parse_args(["scan"] + out)
        self.assertEqual(args.profile, "standard")
        for off in ("no_expand", "no_passive", "no_udp", "no_deep_ports",
                    "aggressive", "ai", "ai_loop"):
            self.assertFalse(getattr(args, off), off)

    def test_no_terminal_or_no_prompt_asks_nothing(self):
        for argv, tty in ((["app.example.com"], False),
                          (["app.example.com", "--no-prompt"], True)):
            ns, out, asked = self._menu(argv, [], tty=tty)
            self.assertEqual(asked, [])
            self.assertNotIn("--profile", out)
