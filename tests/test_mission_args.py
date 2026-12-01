import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from assay import mission


def make_db(path: Path, targets):
    c = sqlite3.connect(str(path))
    c.executescript("""
CREATE TABLE runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started REAL, finished REAL, profile TEXT, targets TEXT, args TEXT);
CREATE TABLE findings (fid TEXT, title TEXT, triage TEXT, status TEXT, severity TEXT,
 confidence TEXT, module TEXT, tags TEXT, refs TEXT, evidence TEXT, score REAL);
CREATE TABLE hosts (host TEXT, ip TEXT, data TEXT);
CREATE TABLE web (url TEXT, host TEXT, port INTEGER, status INTEGER, title TEXT);""")
    c.execute("INSERT INTO runs (targets) VALUES (?)", (json.dumps(targets),))
    c.execute("INSERT INTO hosts VALUES ('app.example.com','1.2.3.4',?)",
              (json.dumps({"ports": [{"port": 443, "state": "open"}]}),))
    c.execute("INSERT INTO web VALUES ('https://app.example.com:443/login','app.example.com',443,200,'t')")
    c.commit()
    c.close()


class ArgTests(unittest.TestCase):
    def test_scan_args_pass_through_unchanged(self):
        ns, scan = mission.split_args(["targets.json", "--profile", "quick", "--no-open", "--no-screens"])
        self.assertTrue(ns.no_screens)
        self.assertEqual(scan[:4], ["targets.json", "--profile", "quick", "--no-open"])
        self.assertEqual(scan[-2:], ["--out", "assay-out"])

    def test_name_and_out_are_kept_for_scan(self):
        ns, scan = mission.split_args(["a.example.com", "-n", "lab", "--out", "o"])
        self.assertEqual((ns.name, ns.out), ("lab", "o"))
        self.assertIn("-n", scan)
        self.assertIn("lab", scan)

    def test_skip_scan_flag(self):
        ns, scan = mission.split_args(["--skip-scan", "x.example.com"])
        self.assertTrue(ns.skip_scan)
        self.assertNotIn("--skip-scan", scan)

    def test_find_folder_named_and_newest(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "one").mkdir()
            (out / "two").mkdir()
            (out / "one" / "assay.db").write_text("")
            (out / "two" / "assay.db").write_text("")
            import os
            os.utime(out / "one" / "assay.db", (1, 1))
            self.assertEqual(mission.find_folder(out, "one"), out / "one")
            self.assertEqual(mission.find_folder(out, ""), out / "two")
            self.assertIsNone(mission.find_folder(out, "missing"))
            self.assertIsNone(mission.find_folder(out / "nope", ""))


class PlanTests(unittest.TestCase):
    def test_plan_from_db(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "assay.db"
            make_db(p, ["app.example.com", "*.corp.example.org", "10.0.0.0/24"])
            db = mission.load_db(p)
            self.assertEqual(db["run_targets"][0], "app.example.com")
            pl = mission.plan(db)
            self.assertEqual(pl["origins"], ["https://app.example.com/"])
            self.assertIn("example.com", pl["apexes"])
            self.assertIn("example.org", pl["apexes"])
            self.assertEqual(pl["ips"], {"1.2.3.4": [443]})

    def test_plan_falls_back_to_targets_when_no_web(self):
        db = {"web": [], "hosts": [], "run_targets": ["https://a.example.com/x", "b.example.com", "10.0.0.1"],
              "findings": []}
        self.assertEqual(mission.plan(db)["origins"],
                         ["https://a.example.com/", "https://b.example.com/"])

    def test_other_base_domains_accepts_collection(self):
        g = mission.other_base_domains(["a.example.com", "b.other.org", "c.third.net"],
                                       {"example.com", "other.org"})
        self.assertEqual(set(g), {"third.net"})


if __name__ == "__main__":
    unittest.main()
