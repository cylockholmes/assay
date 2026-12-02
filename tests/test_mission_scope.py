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

    def run_mission(self, findings=(), assoc=None):
        d = tempfile.mkdtemp()
        out = Path(d)
        (out / "lab").mkdir()
        make_db(out / "lab" / "assay.db", findings)
        assoc = assoc or {}

        def fake_shot(url, dest, resolve_to=None, timeout=45):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"\x89PNG\r\n\x1a\nfake")
            return True

        probes = [{"domain": n[0], "scheme": "https", "port": 443, "status": 200,
                   "title": "Other", "ip": "192.0.2.10"} for n in assoc.values()]
        with mock.patch.object(mission, "chrome_bin", lambda: "/usr/bin/chromium"), \
                mock.patch.object(mission, "screenshot", fake_shot), \
                mock.patch.object(mission, "katana_spider",
                                  lambda o, timeout=180, ctx=None: [
                                      {"url": o + "a", "status": 200, "source": "katana", "depth": 1}]), \
                mock.patch.object(mission, "discover_associated",
                                  lambda ip, own, ports: (assoc, ["reverse DNS (PTR) of %s -> none" % ip])), \
                mock.patch.object(mission, "probe_associated", lambda ip, dom, ports: probes), \
                mock.patch.object(mission, "enum_subdomains",
                                  lambda apex, extra=(): ["app.example.com", "dev.example.com"]), \
                mock.patch.object(mission, "resolve", lambda n: ""), \
                mock.patch.object(tools, "have", lambda n: n == "katana"):
            v = mission.mission(["app.example.com", "--no-prompt", "--out", str(out), "-n", "lab"],
                                out, "lab", screens=True, skip_scan=True)
        return v, out / "lab", out / "mission-lab.zip"

    def test_pass_writeup_has_numbered_steps_tools_and_screens(self):
        v, folder, z = self.run_mission(assoc={"other-brand.test": ["other-brand.test"]})
        self.assertTrue(v.passed)
        md = (folder / "mission-writeup.md").read_text()
        for want in ("Step 1", "Step 2", "Step 6", "Screenshot 1", "Tools used", "katana",
                     "other-brand.test", "PASS"):
            self.assertIn(want, md)
        shots = sorted(p.name for p in (folder / "screens").glob("*.png"))
        self.assertTrue(shots[0].startswith("01-"))
        self.assertTrue(any("other-brand" in s for s in shots))
        names = zipfile.ZipFile(z).namelist()
        for want in ("mission-writeup.html", "spider-report.txt", "scanner-report.txt",
                     "subdomains.txt", "conclusion.md"):
            self.assertIn(want, names)
        # Step 2 (spider) precedes Step 3 (vulnerability scanner).
        self.assertLess(md.index("Step 2: Spider the target"),
                        md.index("Step 3: Run the vulnerability scanner"))

    def test_fail_goes_to_vuln_queue(self):
        f = ("f1", "SQL injection in id", "https://app.example.com/?id=1", "CHASE", "new", "high",
             "confirmed", "web_sqli", "boolean-based", "[]", "[]", "[]", 9.0)
        v, folder, _ = self.run_mission(findings=[f])
        self.assertFalse(v.passed)
        self.assertIn("SQL injection", (folder / "vuln-queue.md").read_text())
        self.assertIn("FAIL", (folder / "mission-writeup.md").read_text())


if __name__ == "__main__":
    unittest.main()
