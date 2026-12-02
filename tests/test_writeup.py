import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from assay import mission, writeup
from assay.writeup import Shot, Step

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 16


@pytest.fixture
def fake_shot(monkeypatch):
    def _shot(url, dest, resolve_to=None, timeout=45):
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_bytes(PNG)
        return True
    monkeypatch.setattr(mission, "screenshot", _shot)


def png(folder, name):
    p = folder / "raw" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(PNG)
    return p


def verdict(result="PASS", reasons=(), findings=()):
    return SimpleNamespace(result=result, reasons=list(reasons),
                           full_findings=list(findings), passed=result == "PASS")


def F(title, **kw):
    d = {"title": title, "triage": "CHASE", "status": "new", "severity": "high",
         "confidence": "firm", "module": "", "target": "https://a.example/x",
         "detail": "d", "evidence": [{"kind": "http", "request": "GET /", "response": "200"}],
         "tags": []}
    d.update(kw)
    return d


def steps_for(tmp_path, landing=False):
    s_spider = Step("Spider the target", "p", ["katana"], ["katana -u x"], "ok",
                    artifacts=["spider.txt"],
                    shots=[Shot("Spider output", png(tmp_path, "a.png"))])
    s_scan = Step("Vulnerability scan", "p", ["nuclei"], ["nuclei"], "ok",
                  artifacts=["scanner-report.txt"],
                  shots=[Shot("Scanner output", png(tmp_path, "b.png"))])
    shots = [Shot("Port probe", png(tmp_path, "c.png"))]
    if landing:
        shots.append(Shot("Landing page of https://other.example/", png(tmp_path, "d.png")))
    s_res = Step("Research associated base domains", "p", ["curl"], ["curl"], "ok",
                 shots=shots)
    s_sub = Step("Subdomain enumeration", "p", ["subfinder"], ["subfinder"], "none")
    return [s_spider, s_scan, s_res, s_sub]


def test_number_screens_order_and_rename(tmp_path, fake_shot):
    st = steps_for(tmp_path, landing=True)
    st[0].shots.append(Shot("Missing one", tmp_path / "nope.png"))
    shots = writeup.number_screens(tmp_path, st)
    assert [s.number for s in shots] == [1, 2, 3, 4]
    names = [s.final.name for s in shots]
    assert names[0] == "01-spider-output.png"
    assert names[3].startswith("04-landing-page")
    assert all((tmp_path / "screens" / n).exists() for n in names)
    missing = st[0].shots[1]
    assert missing.number == 0 and missing.final is None


def test_number_screens_removes_unnumbered_original(tmp_path, fake_shot):
    sh = writeup.evidence_shot(tmp_path, "Cap", "cmd", "out <b>", "raw1")
    assert sh.path and sh.path.exists()
    assert "&lt;b&gt;" in (tmp_path / "evidence" / "raw1.html").read_text()
    assert (tmp_path / "evidence" / "raw1.txt").exists()
    writeup.number_screens(tmp_path, [Step("t", "p", [], [], "r", shots=[sh])])
    assert not (tmp_path / "screens" / "raw1.png").exists()
    assert (tmp_path / "screens" / "01-cap.png").exists()


def test_vuln_queue_empty_is_none(tmp_path):
    assert writeup.write_vuln_queue(tmp_path, []) is None
    assert not (tmp_path / "vuln-queue.md").exists()


def test_vuln_queue_entries(tmp_path):
    p = writeup.write_vuln_queue(tmp_path, [F("SQLi in id"), F("XSS")])
    text = p.read_text()
    assert "SQLi in id" in text and "XSS" in text


def test_scanner_report(tmp_path):
    names = writeup.write_scanner_report(
        tmp_path, [F("A"), F("B", status="duplicate", triage="NOTE")])
    assert names == ["scanner-report.json", "scanner-report.txt"]
    data = json.loads((tmp_path / "scanner-report.json").read_text())
    assert [r["muted"] for r in data["findings"]] == [False, True]
    txt = (tmp_path / "scanner-report.txt").read_text()
    assert "Triage" in txt and "A" in txt and "[muted]" in txt


def _write(tmp_path, v, landing=False, atts=None, summary="Crawled and scanned."):
    st = steps_for(tmp_path, landing)
    writeup.number_screens(tmp_path, st)
    return writeup.write_writeup(
        tmp_path, codename="OWL", assets=["a.example"], verdict=v, steps=st,
        tools_used=[("katana", "v1.8.0"), ("nuclei", "")], summary=summary,
        attachments=atts or ["spider.txt", "scanner-report.txt"],
        started="2026-01-01 10:00")


def test_template_labels_and_order(tmp_path, fake_shot):
    md, _ = _write(tmp_path, verdict())
    t = md.read_text()
    assert t.startswith("# Mission write-up — OWL")
    labels = ["## Testing Methodology", "Assets tested:", "Tools used:", "Steps:",
              "## Conclusion", "Result: no vulnerabilities were discovered",
              "Testing conducted:", "Crawled and scanned."]
    pos = [t.index(x) for x in labels]
    assert pos == sorted(pos)
    assert "1. a.example" in t
    assert "1. katana v1.8.0" in t and "2. nuclei\n" in t
    assert "Mission result: PASS" in t
    assert "Concerns:" not in t and "Vuln queue" not in t
    assert "Mission requirements" not in t


def test_steps_reference_numbered_screenshots(tmp_path, fake_shot):
    md, _ = _write(tmp_path, verdict(), landing=True)
    t = md.read_text()
    assert "1. Spider the target: ok (Screenshot 1: Spider output)" in t
    assert ("3. Research associated base domains: ok (Screenshot 3: Port probe; "
            "Screenshot 4: Landing page of https://other.example/)") in t
    assert "4. Subdomain enumeration: none (no screenshot)" in t
    assert "screens/01-spider-output.png" in t


def test_vulnerable_result_and_fail_concerns(tmp_path, fake_shot):
    v = verdict("FAIL", ["1 CHASE finding", "second"], [F("SQLi")])
    md, ht = _write(tmp_path, v)
    t = md.read_text()
    assert "Result: the asset is vulnerable" in t
    assert "Mission result: FAIL" in t
    assert "Concerns:\n1. 1 CHASE finding\n2. second" in t
    assert "Findings submitted to the Vuln queue: see vuln-queue.md" in t
    assert "Result: the asset is vulnerable" in ht.read_text()


def test_fail_without_findings_is_not_vulnerable(tmp_path, fake_shot):
    md, _ = _write(tmp_path, verdict("FAIL", ["concern"]))
    t = md.read_text()
    assert "Result: no vulnerabilities were discovered" in t
    assert "Mission result: FAIL" in t and "1. concern" in t
    assert "Vuln queue" not in t


def test_html_relative_screens_and_escaping(tmp_path, fake_shot):
    _, ht = _write(tmp_path, verdict(), landing=True, summary="<script>x</script>")
    h = ht.read_text()
    assert 'src="screens/01-spider-output.png"' in h
    assert str(tmp_path) not in h
    assert "Screenshot 4: Landing page of https://other.example/" in h
    assert "<h2>Testing Methodology</h2>" in h and "Assets tested:" in h
    assert "<script>x</script>" not in h and "&lt;script&gt;" in h


def test_uncaptured_shots_not_referenced(tmp_path, fake_shot):
    st = [Step("Spider the target", "p", ["katana"], [], "ok",
               shots=[Shot("Gone", None)])]
    writeup.number_screens(tmp_path, st)
    md, _ = writeup.write_writeup(
        tmp_path, codename="X", assets=["t"], verdict=verdict(), steps=st,
        tools_used=[], summary="s", attachments=[])
    t = md.read_text()
    assert "1. Spider the target: ok (no screenshot)" in t



def test_tool_version_never_raises(monkeypatch):
    from assay import tools

    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(tools, "run", boom)
    assert writeup.tool_version("katana") == ""
    assert writeup.tool_version("assay").startswith("v")


def test_tool_version_parses(monkeypatch):
    from assay import tools
    monkeypatch.setattr("shutil.which", lambda n: "/bin/" + n)
    monkeypatch.setattr(tools, "run", lambda cmd, timeout=0: SimpleNamespace(
        out="\n katana v1.8.0\n", err="", rc=0))
    assert writeup.tool_version("katana") == "v1.8.0"


def test_tool_version_strips_colour_and_banner(monkeypatch):
    from assay import tools
    monkeypatch.setattr("shutil.which", lambda n: "/bin/" + n)
    monkeypatch.setattr(tools, "run", lambda cmd, timeout=0: SimpleNamespace(
        out="", err="[\x1b[34mINF\x1b[0m] Current version: v1.8.0\n", rc=0))
    assert writeup.tool_version("katana") == "v1.8.0"
