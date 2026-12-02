"""Mission write-up: Testing Methodology / Conclusion template plus a
screenshot and attachment appendix.

mission.py imports this module, so mission helpers are imported lazily
inside functions to avoid a circular import.
"""

from __future__ import annotations

import html
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

MAX_OUTPUT_LINES = 120


@dataclass
class Shot:
    caption: str
    path: Path | None
    number: int = 0
    final: Path | None = None


@dataclass
class Step:
    title: str
    purpose: str
    tools: list[str]
    commands: list[str]
    result: str
    output: str = ""
    artifacts: list[str] = field(default_factory=list)
    shots: list[Shot] = field(default_factory=list)


# --------------------------------------------------------------------------
# Tool versions
# --------------------------------------------------------------------------


def tool_version(name: str) -> str:
    """Best-effort 'name vX.Y.Z' string; '' if unknown. Never raises."""
    try:
        if name == "assay":
            # With the git build, so a write-up names the exact code it ran.
            from assay import __version__, env
            build = env.git_build_meta()
            return "v%s%s" % (__version__, " (%s)" % build if build else "")
        from assay import tools
        if name in ("chromium", "chrome", "chromium-browser", "google-chrome"):
            from assay import mission
            exe = mission.chrome_bin() or shutil.which(name) or ""
            if not exe:
                return ""
            flags = [["--version"]]
        else:
            exe = shutil.which(name) or ""
            if not exe and tools.have(name):
                exe = name
            if not exe:
                return ""
            flags = [["-version"], ["--version"], ["-V"]]
        for fl in flags:
            p = tools.run([exe, *fl], timeout=10)
            text = re.sub(r"\x1b\[[0-9;]*m", "", (p.out or "") + "\n" + (p.err or ""))
            m = re.search(r"\bv?(\d+\.\d+(?:\.\d+)?(?:[-+.][0-9A-Za-z.]+)?)", text)
            if m:
                return "v" + m.group(1)
    except Exception:  # noqa: BLE001 - best effort by contract
        return ""
    return ""


# --------------------------------------------------------------------------
# Evidence screenshots
# --------------------------------------------------------------------------

_TERM_CSS = (
    "body{background:#0d1117;color:#c9d1d9;font:14px/1.45 'DejaVu Sans Mono',"
    "Menlo,Consolas,monospace;margin:0;padding:24px}"
    ".cap{color:#8b949e;font-size:13px;margin-bottom:12px}"
    ".cmd{color:#7ee787;margin-bottom:8px;white-space:pre-wrap;word-break:break-all}"
    "pre{margin:0 0 16px;white-space:pre-wrap;word-break:break-all}"
)


def _clip(output: str, limit: int = MAX_OUTPUT_LINES) -> str:
    lines = (output or "").splitlines()
    if len(lines) > limit:
        extra = len(lines) - limit
        lines = lines[:limit] + ["... [%d more lines truncated; see attached file]" % extra]
    return "\n".join(lines)


def evidence_shot(folder: Path, caption: str, command, output: str = "",
                  name: str = "evidence", image: Path | None = None) -> Shot:
    """A terminal-style capture: each command as run, then its output.

    `command` is one command string (with `output`), or a list of
    (command, output) pairs rendered one after another like a shell
    session. `image` (a landing-page PNG) is shown under the command that
    produced it, so the screenshot carries the command and the result."""
    from assay import mission
    blocks = list(command) if isinstance(command, (list, tuple)) else [(command, output)]
    ev = folder / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    budget = MAX_OUTPUT_LINES
    parts = []
    for cmd, out in blocks:
        body = _clip(out or "", max(8, budget // max(1, len(blocks))))
        parts.append("<div class=\"cmd\">$ %s</div><pre>%s</pre>"
                     % (html.escape(cmd), html.escape(body)))
    if image is not None and Path(image).exists():
        parts.append("<img src=\"%s\" style=\"max-width:100%%;border:1px solid #30363d;"
                     "margin-top:8px\">" % html.escape(Path(image).resolve().as_uri()))
    page = ev / ("%s.html" % name)
    page.write_text(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>%s</title>"
        "<style>%s</style></head><body><div class=\"cap\">%s</div>%s</body></html>\n"
        % (html.escape(caption), _TERM_CSS, html.escape(caption), "".join(parts)),
        encoding="utf-8")
    (ev / ("%s.txt" % name)).write_text(
        "".join("$ %s\n%s\n" % (c, o or "") for c, o in blocks), encoding="utf-8")
    dest = folder / "screens" / ("%s.png" % name)
    ok = False
    try:
        ok = mission.screenshot("file://" + str(page.resolve()), dest,
                                height=1100 if image is not None else 900)
    except TypeError:
        ok = mission.screenshot("file://" + str(page.resolve()), dest)
    except Exception:  # noqa: BLE001
        ok = False
    return Shot(caption, dest if ok and dest.exists() else None)


def number_screens(folder: Path, steps: list[Step]) -> list[Shot]:
    from assay import mission
    screens = (folder / "screens").resolve()
    out: list[Shot] = []
    n = 0
    for step in steps:
        for shot in step.shots:
            src = shot.path
            if not src or not Path(src).exists():
                shot.number = 0
                shot.final = None
                continue
            n += 1
            src = Path(src)
            dest = screens / ("%02d-%s.png" % (n, mission.slug(shot.caption)))
            dest.parent.mkdir(parents=True, exist_ok=True)
            if src.resolve() != dest.resolve():
                shutil.copyfile(src, dest)
                if src.resolve().parent == screens:
                    src.unlink()
            shot.number = n
            shot.final = dest
            shot.path = dest
            out.append(shot)
    return out


# --------------------------------------------------------------------------
# Vuln queue and scanner report
# --------------------------------------------------------------------------


def _to_finding(d: dict):
    from dataclasses import fields as dc_fields

    from assay.models import Evidence, Finding
    fkeys = {f.name for f in dc_fields(Finding)}
    ekeys = {f.name for f in dc_fields(Evidence)}
    kw = {k: v for k, v in d.items() if k in fkeys and k not in ("evidence", "created")}
    for k in ("refs", "tags"):
        if not isinstance(kw.get(k, []), list):
            kw.pop(k, None)
    for k in ("created", "score"):
        if isinstance(d.get(k), (int, float)):
            kw[k] = d[k]
    ev = []
    for e in d.get("evidence") or []:
        if isinstance(e, dict):
            ev.append(Evidence(**{k: str(v) for k, v in e.items() if k in ekeys}))
    kw["evidence"] = ev
    for k in list(kw):
        if kw[k] is None:
            kw.pop(k)
    return Finding(**kw)


def _fallback_entry(d: dict) -> str:
    lines = ["# %s" % d.get("title", "(untitled)"), "",
             "**Target:** `%s`  " % d.get("target", ""),
             "**Severity:** %s  " % d.get("severity", ""),
             "**Confidence:** %s" % d.get("confidence", ""), "",
             "## Detail", (d.get("detail") or "").strip() or "(none)", ""]
    ev = d.get("evidence") or []
    if ev:
        lines += ["## Evidence", ""]
        for e in ev[:3]:
            if isinstance(e, dict):
                blob = "\n\n".join(str(e.get(k, "")).strip()
                                   for k in ("request", "response", "output")
                                   if e.get(k))
            else:
                blob = str(e)
            lines += ["```", blob[:1400], "```", ""]
    return "\n".join(lines)


def write_vuln_queue(folder: Path, findings: list[dict]) -> Path | None:
    if not findings:
        return None
    from assay import submission
    parts = ["# Vuln queue submission", "",
             "%d finding(s) for submission. Review each entry before filing." % len(findings),
             ""]
    for i, d in enumerate(findings, 1):
        try:
            entry = submission.draft(_to_finding(d))
        except Exception:  # noqa: BLE001 - fall back to a plain entry
            entry = _fallback_entry(d)
        parts += ["---", "", "## Entry %d" % i, "", entry, ""]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "vuln-queue.md"
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")
    return path


_MUTED = ("reported", "duplicate", "false-positive", "ignored")


def write_scanner_report(folder: Path, findings: list[dict],
                         tool_runs: list[dict] | None = None) -> list[str]:
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    for d in findings:
        r = {k: d.get(k) for k in ("title", "triage", "severity", "confidence", "module",
                                   "target", "detail", "status", "tags", "impact")}
        r["evidence"] = d.get("evidence") or []
        r["muted"] = (d.get("status") or "new") in _MUTED
        rows.append(r)
    (folder / "scanner-report.json").write_text(
        json.dumps({"findings": rows, "tool_runs": tool_runs or []},
                   indent=2, default=str), encoding="utf-8")
    lines = ["Vulnerability scanner report", "",
             "%-4s %-7s %-9s %-10s %-50s %s"
             % ("#", "Triage", "Severity", "Confidence", "Title", "Target")]
    for i, r in enumerate(rows, 1):
        title = str(r["title"] or "")[:50] + ("  [muted]" if r["muted"] else "")
        lines.append("%-4d %-7s %-9s %-10s %-50s %s" % (
            i, r["triage"] or "", r["severity"] or "", r["confidence"] or "",
            title, r["target"] or ""))
    if not rows:
        lines.append("(no findings)")
    (folder / "scanner-report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return ["scanner-report.json", "scanner-report.txt"]


# --------------------------------------------------------------------------
# Write-up
# --------------------------------------------------------------------------

_RESULT_FILE = "vuln-queue.md"


def _tool_label(tool: tuple[str, str]) -> str:
    name, ver = tool
    return ("%s %s" % (name, ver)).strip() if ver else str(name)


def _step_text(step: Step) -> str:
    refs = ["Screenshot %d: %s" % (sh.number, sh.caption)
            for sh in step.shots if sh.number > 0]
    head = ": ".join(p for p in (step.title, step.result) if p)
    return "%s (%s)" % (head, "; ".join(refs) if refs else "no screenshot")


def _ctx(codename, assets, verdict, steps, tools_used, summary, attachments,
         notes, started, finished) -> dict:
    when = started if not finished else "%s – %s" % (started or "?", finished)
    vulnerable = bool(verdict.full_findings)
    result = ("the asset is vulnerable" if vulnerable
              else "no vulnerabilities were discovered")
    mission_result = "PASS" if verdict.result == "PASS" else verdict.result
    return {
        "codename": codename, "when": when, "assets": [str(a) for a in assets],
        "tools": [_tool_label(t) for t in tools_used],
        "steps": [_step_text(s) for s in steps],
        "result": result, "summary": summary, "mission_result": mission_result,
        "failed": verdict.result == "FAIL", "reasons": list(verdict.reasons),
        "queued": vulnerable, "attachments": list(attachments), "notes": list(notes),
        "shots": [sh for s in steps for sh in s.shots if sh.number > 0 and sh.final],
    }


def _build_md(c: dict) -> str:
    a = ["# Mission write-up — %s" % c["codename"], ""]
    if c["when"]:
        a += [c["when"], ""]
    a += ["## Testing Methodology", "", "Assets tested:"]
    a += ["%d. %s" % (i, x) for i, x in enumerate(c["assets"], 1)] or ["(none)"]
    a += ["", "Tools used:"]
    a += ["%d. %s" % (i, x) for i, x in enumerate(c["tools"], 1)] or ["(none)"]
    a += ["", "Steps:"]
    a += ["%d. %s" % (i, x) for i, x in enumerate(c["steps"], 1)] or ["(none)"]
    a += ["", "## Conclusion", "", "Result: %s" % c["result"], "",
          "Testing conducted:", c["summary"] or "(none)", "",
          "Mission result: %s" % c["mission_result"]]
    if c["failed"]:
        a += ["", "Concerns:"]
        a += ["%d. %s" % (i, r) for i, r in enumerate(c["reasons"], 1)] \
            or ["1. (no reason recorded)"]
    if c["queued"]:
        a += ["", "Findings submitted to the Vuln queue: see %s" % _RESULT_FILE]
    a += ["", "---", "", "## Screenshots", ""]
    a += ["%d. Screenshot %d: %s — screens/%s" % (i, sh.number, sh.caption, sh.final.name)
          for i, sh in enumerate(c["shots"], 1)] or ["(none)"]
    a += [""]
    for sh in c["shots"]:
        a += ["**Screenshot %d: %s**" % (sh.number, sh.caption), "",
              "![Screenshot %d](screens/%s)" % (sh.number, sh.final.name), ""]
    a += ["## Attachments", ""]
    a += ["- [%s](%s)" % (x, x) for x in c["attachments"]] or ["- (none)"]
    if c["notes"]:
        a += ["", "## Notes", "", *["- %s" % n for n in c["notes"]]]
    a += [""]
    return "\n".join(a)


_HTML_CSS = (
    "body{font:15px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#1a1a1a;"
    "background:#fff;max-width:960px;margin:0 auto;padding:24px}"
    "img{max-width:100%;border:1px solid #bbb}figure{margin:12px 0}"
    "figcaption{font-weight:600;margin-bottom:4px}"
    "p.l{font-weight:600;margin:16px 0 4px}.muted{color:#666}"
    "@media print{body{max-width:none}img{page-break-inside:avoid}}"
)


def _ol(items: list[str]) -> str:
    return "<ol>%s</ol>" % "".join("<li>%s</li>" % html.escape(x) for x in items)


def _build_html(c: dict) -> str:
    e = html.escape
    h = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
         "<title>Mission write-up — %s</title><style>%s</style></head><body>"
         % (e(c["codename"]), _HTML_CSS),
         "<h1>Mission write-up — %s</h1>" % e(c["codename"])]
    if c["when"]:
        h.append("<p class=\"muted\">%s</p>" % e(c["when"]))
    h += ["<h2>Testing Methodology</h2>",
          "<p class=\"l\">Assets tested:</p>", _ol(c["assets"]) if c["assets"] else "<p>(none)</p>",
          "<p class=\"l\">Tools used:</p>", _ol(c["tools"]) if c["tools"] else "<p>(none)</p>",
          "<p class=\"l\">Steps:</p>", _ol(c["steps"]) if c["steps"] else "<p>(none)</p>",
          "<h2>Conclusion</h2>",
          "<p>Result: %s</p>" % e(c["result"]),
          "<p class=\"l\">Testing conducted:</p>",
          "<p>%s</p>" % (e(c["summary"]).replace("\n", "<br>") or "(none)"),
          "<p>Mission result: %s</p>" % e(c["mission_result"])]
    if c["failed"]:
        h += ["<p class=\"l\">Concerns:</p>",
              _ol(c["reasons"] or ["(no reason recorded)"])]
    if c["queued"]:
        h.append("<p>Findings submitted to the Vuln queue: see <a href=\"%s\">%s</a></p>"
                 % (_RESULT_FILE, _RESULT_FILE))
    h += ["<hr>", "<h2>Screenshots</h2>"]
    h.append(_ol(["Screenshot %d: %s — screens/%s" % (sh.number, sh.caption, sh.final.name)
                  for sh in c["shots"]]) if c["shots"] else "<p>(none)</p>")
    for sh in c["shots"]:
        cap = "Screenshot %d: %s" % (sh.number, sh.caption)
        h.append("<figure><figcaption>%s</figcaption><img src=\"screens/%s\" alt=\"%s\">"
                 "</figure>" % (e(cap), e(sh.final.name, True), e(cap)))
    h.append("<h2>Attachments</h2><ul>%s</ul>" % ("".join(
        "<li><a href=\"%s\">%s</a></li>" % (e(x, True), e(x)) for x in c["attachments"])
        or "<li>(none)</li>"))
    if c["notes"]:
        h.append("<h2>Notes</h2><ul>%s</ul>"
                 % "".join("<li>%s</li>" % e(n) for n in c["notes"]))
    h.append("</body></html>\n")
    return "\n".join(h)


def write_writeup(folder: Path, *, codename: str, assets: list[str], verdict,
                  steps: list[Step], tools_used: list[tuple[str, str]], summary: str,
                  attachments: list[str], notes: list[str] = (),
                  started: str = "", finished: str = "") -> tuple[Path, Path]:
    c = _ctx(codename, assets, verdict, steps, tools_used, summary, attachments,
             notes, started, finished)
    folder.mkdir(parents=True, exist_ok=True)
    md = folder / "mission-writeup.md"
    ht = folder / "mission-writeup.html"
    md.write_text(_build_md(c), encoding="utf-8")
    ht.write_text(_build_html(c), encoding="utf-8")
    return md, ht
