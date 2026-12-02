"""Mission-style write-up: numbered steps, numbered
screenshots, tool list, and a PASS/FAIL conclusion.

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
            from assay import version_string
            return version_string()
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
    "pre{margin:0;white-space:pre-wrap;word-break:break-all}"
)


def _clip(output: str, limit: int = MAX_OUTPUT_LINES) -> str:
    lines = (output or "").splitlines()
    if len(lines) > limit:
        extra = len(lines) - limit
        lines = lines[:limit] + ["... [%d more lines truncated; see attached file]" % extra]
    return "\n".join(lines)


def evidence_shot(folder: Path, caption: str, command: str, output: str,
                  name: str) -> Shot:
    from assay import mission
    ev = folder / "evidence"
    ev.mkdir(parents=True, exist_ok=True)
    body = _clip(output)
    page = ev / ("%s.html" % name)
    page.write_text(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>%s</title>"
        "<style>%s</style></head><body><div class=\"cap\">%s</div>"
        "<div class=\"cmd\">$ %s</div><pre>%s</pre></body></html>\n"
        % (html.escape(caption), _TERM_CSS, html.escape(caption),
           html.escape(command), html.escape(body)),
        encoding="utf-8")
    (ev / ("%s.txt" % name)).write_text(
        "$ %s\n%s\n" % (command, output or ""), encoding="utf-8")
    dest = folder / "screens" / ("%s.png" % name)
    ok = False
    try:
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


def _classify(step: Step) -> str:
    text = (step.title + " " + " ".join(step.tools)).lower()
    if "subdomain" in text:
        return "subdomains"
    if any(w in text for w in ("spider", "crawl", "katana")):
        return "spider"
    if any(w in text for w in ("vulnerab", "scanner", "nuclei")):
        return "scanner"
    if any(w in text for w in ("base domain", "associated", "other port", "other domain")):
        return "research"
    return ""


def _stepnums(steps: list[Step], kind: str) -> list[int]:
    return [i for i, s in enumerate(steps, 1) if _classify(s) == kind]


def _fmt_steps(nums: list[int]) -> str:
    return ", ".join("Step %d" % n for n in nums)


def _requirements(steps: list[Step], attachments: list[str]) -> list[tuple[str, bool, str]]:
    """(requirement, done, detail) for each spec bullet."""
    def att(word: str) -> list[str]:
        return [a for a in attachments if word in a.lower()]

    out = []
    sp, sc = _stepnums(steps, "spider"), _stepnums(steps, "scanner")
    files = att("spider") + att("scanner")
    done = bool(sp and sc)
    detail = ("%s (spider), %s (scanner); attached: %s"
              % (_fmt_steps(sp), _fmt_steps(sc), ", ".join(files) or "none")
              if done else "spider and/or scanner step missing")
    out.append(("Spider the URL, then run a vulnerability scanner; attach both reports",
                done, detail))

    rs = _stepnums(steps, "research")
    landing = [(i, sh) for i, s in enumerate(steps, 1) for sh in s.shots
               if sh.caption.lower().startswith("landing page")]
    if not rs:
        out.append(("Research other base domains on the IP (other ports), with testing "
                    "screenshots", False, "research step missing"))
    elif landing:
        nums = ", ".join("Screenshot %d" % sh.number if sh.number else "uncaptured screenshot"
                         for _, sh in landing)
        out.append(("Research other base domains on the IP (other ports), with testing "
                    "screenshots; screenshot each landing page", True,
                    "%s; landing pages: %s" % (_fmt_steps(rs), nums)))
    else:
        out.append(("Research other base domains on the IP (other ports), with testing "
                    "screenshots", True,
                    "%s; no other base domains found - no landing page screenshots required"
                    % _fmt_steps(rs)))

    sd = _stepnums(steps, "subdomains")
    lists = att("subdomain")
    if not sd:
        out.append(("Attempt subdomain enumeration; attach a list if any found",
                    False, "subdomain step missing"))
    elif lists:
        out.append(("Attempt subdomain enumeration; attach a list if any found", True,
                    "%s; list attached: %s" % (_fmt_steps(sd), ", ".join(lists))))
    else:
        out.append(("Attempt subdomain enumeration; attach a list if any found", True,
                    "%s; none found - not applicable, no list to attach" % _fmt_steps(sd)))
    return out


def _conclusion_req(verdict) -> tuple[str, bool, str]:
    if verdict.passed:
        detail = "PASS - no possible finding or liability returned"
    else:
        detail = "FAIL - %d reason(s) in the conclusion" % len(verdict.reasons)
        if verdict.full_findings:
            detail += "; %d full finding(s) written to vuln-queue.md for the Vuln queue" % len(
                verdict.full_findings)
    return ("Conclude PASS unless a possible finding or liability is returned; full findings "
            "go to the Vuln queue; concerns are explained and the mission fails", True, detail)


def _fig(shot: Shot) -> tuple[str, str]:
    if shot.number and shot.final:
        return "Screenshot %d: %s" % (shot.number, shot.caption), "screens/" + shot.final.name
    return "%s (not captured)" % shot.caption, ""


def _conclusion_lines(verdict) -> tuple[list[str], list[str]]:
    """(plain markdown lines, reasons) for the conclusion."""
    if verdict.result == "PASS":
        return (["**PASS.** No site or result in this mission is a possible finding "
                 "or liability."], [])
    lines = ["**FAIL.** Areas of concern are detailed below.", "",
             "### Reasons for failure", ""]
    lines += ["- %s" % r for r in verdict.reasons] or ["- (no reason recorded)"]
    if verdict.full_findings:
        lines += ["", "### Submitted to the Vuln queue", "",
                  "Full findings are in [%s](%s):" % (_RESULT_FILE, _RESULT_FILE), ""]
        for f in verdict.full_findings:
            lines.append("- %s [%s / %s] - `%s`" % (
                f.get("title", ""), f.get("severity", ""), f.get("confidence", ""),
                f.get("target", "")))
    return lines, list(verdict.reasons)


def _build_md(ctx: dict) -> str:
    steps, verdict = ctx["steps"], ctx["verdict"]
    a = ["# Mission Write-up — %s" % ctx["codename"], "",
         "| | |", "|---|---|",
         "| Target | %s |" % ctx["target"],
         "| IPs | %s |" % (", ".join(ctx["ips"]) or "n/a"),
         "| Date / time | %s |" % ctx["when"],
         "| Result | **%s** |" % verdict.result, "",
         "## Mission requirements", ""]
    for req, done, detail in ctx["reqs"]:
        a.append("- [%s] %s — %s" % ("x" if done else " ", req, detail))
    a += ["", "## Tools used", "", "| Tool | Version | Purpose |", "|---|---|---|"]
    for name, ver, purpose in ctx["tools"]:
        a.append("| %s | %s | %s |" % (name, ver or "unknown", purpose))
    a += ["", "## Steps", ""]
    for i, s in enumerate(steps, 1):
        a += ["### Step %d: %s" % (i, s.title), "", "**Purpose:** %s" % s.purpose, ""]
        if s.tools:
            a += ["**Tools:** %s" % ", ".join(s.tools), ""]
        if s.commands:
            a += ["```", *s.commands, "```", ""]
        a += ["**Result:** %s" % s.result, ""]
        if s.artifacts:
            a += ["**Attachments:**", "", *["- [%s](%s)" % (x, x) for x in s.artifacts], ""]
        for sh in s.shots:
            cap, rel = _fig(sh)
            a += ["**%s**" % cap, ""]
            if rel:
                a += ["![%s](%s)" % (cap, rel), ""]
    a += ["## Conclusion", "", *ctx["concl"], "", "## Attachments", ""]
    a += ["- [%s](%s)" % (x, x) for x in ctx["attachments"]] or ["- (none)"]
    a += ["", "## Screenshot index", "", "| # | Caption | File |", "|---|---|---|"]
    for sh in ctx["shots"]:
        if sh.number and sh.final:
            a.append("| %d | %s | screens/%s |" % (sh.number, sh.caption, sh.final.name))
        else:
            a.append("| - | %s | not captured |" % sh.caption)
    if ctx["notes"]:
        a += ["", "## Notes", "", *["- %s" % n for n in ctx["notes"]]]
    a += ["", "---", "", "_Authorized testing only: performed within the agreed scope "
          "and rules of engagement._", ""]
    return "\n".join(a)


_HTML_CSS = (
    "body{font:15px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#1a1a1a;"
    "background:#fff;max-width:960px;margin:0 auto;padding:24px}"
    "table{border-collapse:collapse;margin:12px 0;width:100%}"
    "th,td{border:1px solid #ccc;padding:6px 10px;text-align:left;vertical-align:top}"
    "th{background:#f3f3f3}pre{background:#f6f6f6;border:1px solid #ddd;padding:10px;"
    "overflow-x:auto;white-space:pre-wrap}code{font-family:Menlo,Consolas,monospace}"
    "img{max-width:100%;border:1px solid #bbb}figure{margin:12px 0}"
    "figcaption{font-weight:600;margin-bottom:4px}"
    ".pass{color:#0a7d2c}.fail{color:#b00020}.muted{color:#666}"
    "@media print{body{max-width:none}img{page-break-inside:avoid}}"
)


def _build_html(ctx: dict) -> str:
    e = html.escape
    steps, verdict = ctx["steps"], ctx["verdict"]
    cls = "pass" if verdict.result == "PASS" else "fail"
    h = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
         "<title>Mission Write-up — %s</title><style>%s</style></head><body>"
         % (e(ctx["codename"]), _HTML_CSS),
         "<h1>Mission Write-up — %s</h1>" % e(ctx["codename"]),
         "<table><tr><th>Target</th><td>%s</td></tr><tr><th>IPs</th><td>%s</td></tr>"
         "<tr><th>Date / time</th><td>%s</td></tr><tr><th>Result</th>"
         "<td class=\"%s\"><strong>%s</strong></td></tr></table>"
         % (e(ctx["target"]), e(", ".join(ctx["ips"]) or "n/a"), e(ctx["when"]),
            cls, e(verdict.result)),
         "<h2>Mission requirements</h2><ul>"]
    for req, done, detail in ctx["reqs"]:
        h.append("<li>%s %s — %s</li>" % ("&#9745;" if done else "&#9744;",
                                                e(req), e(detail)))
    h.append("</ul><h2>Tools used</h2><table><tr><th>Tool</th><th>Version</th>"
             "<th>Purpose</th></tr>")
    for name, ver, purpose in ctx["tools"]:
        h.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
                 % (e(name), e(ver or "unknown"), e(purpose)))
    h.append("</table><h2>Steps</h2>")
    for i, s in enumerate(steps, 1):
        h.append("<h3>Step %d: %s</h3><p><strong>Purpose:</strong> %s</p>"
                 % (i, e(s.title), e(s.purpose)))
        if s.tools:
            h.append("<p><strong>Tools:</strong> %s</p>" % e(", ".join(s.tools)))
        if s.commands:
            h.append("<pre><code>%s</code></pre>" % e("\n".join(s.commands)))
        h.append("<p><strong>Result:</strong> %s</p>" % e(s.result))
        if s.artifacts:
            h.append("<p><strong>Attachments:</strong></p><ul>%s</ul>" % "".join(
                "<li><a href=\"%s\">%s</a></li>" % (e(x, True), e(x)) for x in s.artifacts))
        for sh in s.shots:
            cap, rel = _fig(sh)
            if rel:
                h.append("<figure><figcaption>%s</figcaption><img src=\"%s\" alt=\"%s\">"
                         "</figure>" % (e(cap), e(rel, True), e(cap)))
            else:
                h.append("<p class=\"muted\"><strong>%s</strong></p>" % e(cap))
    h.append("<h2>Conclusion</h2>")
    if verdict.result == "PASS":
        h.append("<p><strong class=\"pass\">PASS.</strong> No site or result in this "
                 "mission is a possible finding or liability.</p>")
    else:
        h.append("<p><strong class=\"fail\">FAIL.</strong> Areas of concern are detailed "
                 "below.</p><h3>Reasons for failure</h3><ul>%s</ul>"
                 % ("".join("<li>%s</li>" % e(r) for r in verdict.reasons)
                    or "<li>(no reason recorded)</li>"))
        if verdict.full_findings:
            h.append("<h3>Submitted to the Vuln queue</h3><p>Full findings are in "
                     "<a href=\"%s\">%s</a>:</p><ul>" % (_RESULT_FILE, _RESULT_FILE))
            for f in verdict.full_findings:
                h.append("<li>%s [%s / %s] - <code>%s</code></li>" % (
                    e(str(f.get("title", ""))), e(str(f.get("severity", ""))),
                    e(str(f.get("confidence", ""))), e(str(f.get("target", "")))))
            h.append("</ul>")
    h.append("<h2>Attachments</h2><ul>%s</ul>" % ("".join(
        "<li><a href=\"%s\">%s</a></li>" % (e(x, True), e(x)) for x in ctx["attachments"])
        or "<li>(none)</li>"))
    h.append("<h2>Screenshot index</h2><table><tr><th>#</th><th>Caption</th>"
             "<th>File</th></tr>")
    for sh in ctx["shots"]:
        if sh.number and sh.final:
            h.append("<tr><td>%d</td><td>%s</td><td>screens/%s</td></tr>"
                     % (sh.number, e(sh.caption), e(sh.final.name)))
        else:
            h.append("<tr><td>-</td><td>%s</td><td>not captured</td></tr>" % e(sh.caption))
    h.append("</table>")
    if ctx["notes"]:
        h.append("<h2>Notes</h2><ul>%s</ul>"
                 % "".join("<li>%s</li>" % e(n) for n in ctx["notes"]))
    h.append("<hr><p class=\"muted\"><em>Authorized testing only: performed within the "
             "agreed scope and rules of engagement.</em></p></body></html>\n")
    return "\n".join(h)


def write_writeup(folder: Path, *, codename: str, target: str, ips: list[str],
                  verdict, steps: list[Step], tools_used: dict[str, str],
                  attachments: list[str], notes: list[str] = (),
                  started: str = "", finished: str = "") -> tuple[Path, Path]:
    purposes: dict[str, list[str]] = {}
    for s in steps:
        for t in s.tools:
            purposes.setdefault(t, []).append(s.title)
    names = list(tools_used) + [t for t in purposes if t not in tools_used]
    tool_rows = [(n, tools_used.get(n, ""), "; ".join(purposes.get(n, [])) or "-")
                 for n in names]
    when = started if not finished else "%s – %s" % (started or "?", finished)
    concl, _ = _conclusion_lines(verdict)
    ctx = {
        "codename": codename, "target": target, "ips": list(ips), "verdict": verdict,
        "steps": steps, "attachments": list(attachments), "notes": list(notes),
        "when": when or "n/a", "tools": tool_rows, "concl": concl,
        "reqs": _requirements(steps, list(attachments)) + [_conclusion_req(verdict)],
        "shots": [sh for s in steps for sh in s.shots],
    }
    folder.mkdir(parents=True, exist_ok=True)
    md = folder / "mission-writeup.md"
    ht = folder / "mission-writeup.html"
    md.write_text(_build_md(ctx), encoding="utf-8")
    ht.write_text(_build_html(ctx), encoding="utf-8")
    return md, ht
