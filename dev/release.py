#!/usr/bin/env python3
"""Bump, check and describe assay's version.

    python dev/release.py current             # print the version
    python dev/release.py bump patch          # 1.1 -> 1.1.1, dates the changelog
    python dev/release.py bump revision       # 1.1.1 -> 1.1.1.1
    python dev/release.py check --base origin/main   # CI: was it bumped?
    python dev/release.py notes 1.1           # that version's changelog text

Which part to bump (see assay/versioning.py):
    major     breaks how assay is driven or what it writes
    minor     a new feature or behaviour change
    patch     a bug fix
    revision  anything smaller: docs, wording, packaging, CI

The version lives in exactly one place, __version__ in assay/__init__.py.
`bump` rewrites that line and turns the "## Unreleased" section of
CHANGELOG.md into "## [X.Y] - YYYY-MM-DD", leaving a fresh empty Unreleased
section above it. Standard library only, so it runs before any install.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from assay import versioning  # noqa: E402

INIT = os.path.join(ROOT, "assay", "__init__.py")
CHANGELOG = os.path.join(ROOT, "CHANGELOG.md")

_VERSION_LINE = re.compile(r'^__version__ = "([^"]+)"$', re.M)
_UNRELEASED = "## Unreleased"


def read_version(text: str) -> str:
    m = _VERSION_LINE.search(text)
    if not m:
        raise SystemExit("no __version__ line found in assay/__init__.py")
    return m.group(1)


def set_version(text: str, version: str) -> str:
    return _VERSION_LINE.sub('__version__ = "%s"' % version, text, count=1)


def section_heading(version: str) -> re.Pattern[str]:
    return re.compile(r"^## \[%s\](?: - .*)?$" % re.escape(version), re.M)


def date_unreleased(changelog: str, version: str, today: str) -> str:
    """Rename the Unreleased section to the new version and open a new one."""
    if section_heading(version).search(changelog):
        raise SystemExit("CHANGELOG.md already has a section for %s" % version)
    if _UNRELEASED not in changelog:
        raise SystemExit("CHANGELOG.md has no '%s' section to release" % _UNRELEASED)
    start = changelog.index(_UNRELEASED) + len(_UNRELEASED)
    nxt = changelog.find("\n## ", start)
    body = changelog[start:nxt if nxt != -1 else len(changelog)]
    if not body.strip():
        raise SystemExit("the Unreleased section of CHANGELOG.md is empty - "
                         "say what changed before bumping")
    return changelog.replace(
        _UNRELEASED, "%s\n\n## [%s] - %s" % (_UNRELEASED, version, today), 1)


def notes(changelog: str, version: str) -> str:
    """The body of one version's changelog section, without its heading."""
    m = section_heading(version).search(changelog)
    if not m:
        return ""
    nxt = changelog.find("\n## ", m.end())
    return changelog[m.end():nxt if nxt != -1 else len(changelog)].strip()


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def _write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def cmd_current(_args) -> int:
    print(read_version(_read(INIT)))
    return 0


def cmd_bump(args) -> int:
    init = _read(INIT)
    old = read_version(init)
    new = versioning.bump(old, args.part)
    today = args.date or _dt.date.today().isoformat()
    changelog = date_unreleased(_read(CHANGELOG), new, today)
    _write(INIT, set_version(init, new))
    _write(CHANGELOG, changelog)
    print("%s -> %s" % (old, new))
    print("Commit assay/__init__.py and CHANGELOG.md with the change. "
          "Merging to main tags it v%s." % new)
    return 0


def cmd_check(args) -> int:
    """Fail unless this tree's version is canonical, higher than the base
    branch's, and has a dated changelog section."""
    current = read_version(_read(INIT))
    problems = []
    try:
        if versioning.normalize(current) != current:
            problems.append("write %s as %s" % (current, versioning.normalize(current)))
    except ValueError as e:
        print("::error::%s" % e)
        return 1
    if args.base:
        try:
            base_init = subprocess.run(
                ["git", "-C", ROOT, "show", "%s:assay/__init__.py" % args.base],
                capture_output=True, text=True, check=True).stdout
        except subprocess.CalledProcessError as e:
            print("::error::could not read the base version from %s: %s"
                  % (args.base, e.stderr.strip()))
            return 1
        base = read_version(base_init)
        if not versioning.is_newer(current, base):
            problems.append(
                "version %s is not higher than %s on %s - run "
                "`python dev/release.py bump <major|minor|patch|revision>`"
                % (current, base, args.base))
    if not notes(_read(CHANGELOG), current):
        problems.append("CHANGELOG.md has no '## [%s] - <date>' section with notes"
                        % current)
    for p in problems:
        print("::error::%s" % p)
    if not problems:
        print("version %s ok" % current)
    return 1 if problems else 0


def cmd_notes(args) -> int:
    version = args.version or read_version(_read(INIT))
    text = notes(_read(CHANGELOG), versioning.normalize(version))
    if not text:
        print("no changelog section for %s" % version, file=sys.stderr)
        return 1
    print(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="release.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("current", help="print the current version").set_defaults(fn=cmd_current)
    b = sub.add_parser("bump", help="raise the version and date the changelog")
    b.add_argument("part", choices=versioning.PARTS)
    b.add_argument("--date", help="release date (default: today)")
    b.set_defaults(fn=cmd_bump)
    c = sub.add_parser("check", help="CI: version is canonical, bumped and logged")
    c.add_argument("--base", help="git ref to compare against, e.g. origin/main")
    c.set_defaults(fn=cmd_check)
    n = sub.add_parser("notes", help="print a version's changelog section")
    n.add_argument("version", nargs="?")
    n.set_defaults(fn=cmd_notes)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
