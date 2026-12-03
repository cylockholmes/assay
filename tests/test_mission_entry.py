import unittest
from unittest import mock

from assay import entry, mission


def F(title, triage="NOTE", **kw):
    d = {"title": title, "triage": triage, "status": "new", "severity": "info",
         "confidence": "firm", "module": "", "tags": []}
    d.update(kw)
    return d


class EntryTests(unittest.TestCase):
    def test_mission_is_dispatched(self):
        with mock.patch.object(mission, "main", return_value=0) as m:
            self.assertEqual(entry.main(["mission", "https://x.example", "--no-screens"]), 0)
            m.assert_called_once_with(["https://x.example", "--no-screens"])

    def test_mission_reports_version_and_runs_nothing(self):
        import contextlib
        import io

        import assay
        buf = io.StringIO()
        with mock.patch.object(mission, "mission") as run, contextlib.redirect_stdout(buf):
            self.assertEqual(mission.main(["--version"]), 0)
        run.assert_not_called()
        self.assertEqual(buf.getvalue().strip(), assay.version_string())

    def test_other_commands_fall_through_to_cli(self):
        with mock.patch("assay.cli.main", return_value=7) as m:
            self.assertEqual(entry.main(["doctor"]), 7)
            m.assert_called_once_with()


class NarrowedRuleTests(unittest.TestCase):
    def test_account_takeover_text_does_not_fail(self):
        v = mission.decide([F("XSS enabling account takeover")], 1, 1)
        self.assertTrue(v.passed)

    def test_takeover_module_fails(self):
        v = mission.decide([F("Dangling CNAME", module="takeover")], 1, 1)
        self.assertFalse(v.passed)

    def test_unregistered_domain_module_fails(self):
        v = mission.decide([F("Unregistered domain loaded as script", module="web_domains")], 1, 1)
        self.assertFalse(v.passed)

    def test_ai_surface_module_fails(self):
        v = mission.decide([F("Ollama exposed", module="ai_surface")], 1, 1)
        self.assertFalse(v.passed)

    def test_subdomain_takeover_phrase_fails(self):
        v = mission.decide([F("Subdomain takeover candidate")], 1, 1)
        self.assertFalse(v.passed)


if __name__ == "__main__":
    unittest.main()
