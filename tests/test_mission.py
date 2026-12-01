import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from assay import mission


def F(title, triage="NOTE", **kw):
    d = {"title": title, "triage": triage, "status": "new", "severity": "info",
         "confidence": "firm", "module": "", "tags": []}
    d.update(kw)
    return d


class VerdictTests(unittest.TestCase):
    def test_pass_when_only_notes(self):
        v = mission.decide([F("Missing HSTS")], 1, 2)
        self.assertTrue(v.passed)
        self.assertEqual(v.reasons, [])

    def test_fail_on_chase_and_look(self):
        v = mission.decide([F("SQLi", "CHASE", severity="high"), F("IDOR?", "LOOK")], 1, 1)
        self.assertFalse(v.passed)
        self.assertEqual(len(v.full_findings), 2)

    def test_muted_findings_ignored(self):
        v = mission.decide([F("Dup", "CHASE", status="duplicate")], 1, 1)
        self.assertTrue(v.passed)

    def test_takeover_fails_even_if_note(self):
        v = mission.decide([F("Subdomain takeover candidate")], 1, 1)
        self.assertFalse(v.passed)

    def test_scan_gap_fails(self):
        v = mission.decide([], 0, 0)
        self.assertFalse(v.passed)
        self.assertIn("scan gap", v.reasons[0])

    def test_scan_error_fails(self):
        self.assertFalse(mission.decide([], 1, 1, "boom").passed)


class DomainTests(unittest.TestCase):
    def test_other_base_domains_excludes_own(self):
        g = mission.other_base_domains(
            ["www.example.com", "api.other.org", "x.other.org", "*.third.co.uk", "10.0.0.1"],
            "example.com")
        self.assertEqual(set(g), {"other.org", "third.co.uk"})
        self.assertEqual(g["other.org"], ["api.other.org", "x.other.org"])

    def test_clean_names(self):
        out = mission.clean_names(["*.A.example.com", "evil.com", "example.com", "bad name"], "example.com")
        self.assertEqual(out, ["a.example.com", "example.com"])

    def test_write_subdomains_skips_empty(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(mission.write_subdomains([], Path(d)))
            self.assertFalse((Path(d) / "subdomains.txt").exists())


class DbAndBundleTests(unittest.TestCase):
    def test_load_db_and_ports(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "assay.db"
            c = sqlite3.connect(str(p))
            c.executescript("""
CREATE TABLE findings (fid TEXT, title TEXT, triage TEXT, status TEXT, severity TEXT,
 confidence TEXT, module TEXT, tags TEXT, refs TEXT, evidence TEXT, score REAL);
CREATE TABLE hosts (host TEXT, ip TEXT, data TEXT);
CREATE TABLE web (url TEXT, host TEXT, port INTEGER, status INTEGER, title TEXT);""")
            c.execute("INSERT INTO findings VALUES ('a','T','LOOK','new','low','firm','m','[\"x\"]','[]','[]',30)")
            c.execute("INSERT INTO hosts VALUES ('h','1.2.3.4',?)",
                      (json.dumps({"ports": [{"port": 443, "state": "open"}, {"port": 22, "state": "closed"}, 8080]}),))
            c.execute("INSERT INTO web VALUES ('https://h',  'h', 443, 200, 't')")
            c.commit(); c.close()
            db = mission.load_db(p)
            self.assertEqual(db["findings"][0]["tags"], ["x"])
            self.assertEqual(mission.open_ports(db["hosts"]), [443, 8080])
            self.assertEqual(len(db["web"]), 1)

    def test_conclusion_and_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)
            (f / "report.html").write_text("<html>")
            (f / "screens").mkdir()
            (f / "screens" / "main.png").write_bytes(b"png")
            v = mission.decide([F("RCE", "CHASE", severity="critical")], 1, 1)
            mission.write_conclusion(f / "conclusion.md", "https://h", v, "1.2.3.4",
                                     {"other.org": ["a.other.org"]},
                                     [{"domain": "a.other.org", "scheme": "https", "port": 443,
                                       "status": 200, "title": "Hi"}],
                                     ["scan"], ["report.html"], [])
            text = (f / "conclusion.md").read_text()
            self.assertIn("**Result:** FAIL", text)
            self.assertIn("RCE", text)
            self.assertIn("other.org", text)
            added = mission.bundle(f, Path(d) / "out.zip")
            self.assertIn("conclusion.md", added)
            self.assertIn("screens/main.png", added)
            self.assertTrue(zipfile.is_zipfile(Path(d) / "out.zip"))

    def test_spider_writer(self):
        with tempfile.TemporaryDirectory() as d:
            mission.write_spider([{"url": "https://h/", "status": 200, "source": "seed", "depth": 0}], Path(d), "native")
            self.assertEqual(json.loads((Path(d) / "spider-report.json").read_text())["count"], 1)
            self.assertIn("https://h/", (Path(d) / "spider-report.txt").read_text())


if __name__ == "__main__":
    unittest.main()
