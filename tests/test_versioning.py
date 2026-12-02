"""The version goes up with every revision: scheme, release script, wiring."""

from __future__ import annotations

import importlib.util
import os
import re

import pytest

import assay
from assay import versioning

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _release():
    spec = importlib.util.spec_from_file_location(
        "release", os.path.join(ROOT, "dev", "release.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("old,part,new", [
    ("1.0", "revision", "1.0.0.1"),
    ("1.0.0.1", "revision", "1.0.0.2"),
    ("1.1", "patch", "1.1.1"),
    ("1.1.1", "minor", "1.2"),
    ("1.1.1.3", "minor", "1.2"),
    ("1.2", "major", "2.0"),
    ("1.2.3.4", "patch", "1.2.4"),
    ("1.0.0", "minor", "1.1"),
])
def test_bump(old, part, new):
    assert versioning.bump(old, part) == new


def test_every_bump_is_higher():
    v = "1.0"
    for part in ("revision", "revision", "patch", "revision", "minor", "major"):
        nxt = versioning.bump(v, part)
        assert versioning.is_newer(nxt, v)
        v = nxt


@pytest.mark.parametrize("raw,canon", [
    ("1.0.0", "1.0"), ("v1.2.0", "1.2"), ("1.0.0.1", "1.0.0.1"), ("2.0.1.0", "2.0.1"),
])
def test_normalize(raw, canon):
    assert versioning.normalize(raw) == canon


@pytest.mark.parametrize("bad", ["1", "1.2.3.4.5", "1.x", "", "1.2-beta"])
def test_parse_rejects(bad):
    with pytest.raises(ValueError):
        versioning.parse(bad)


def test_bump_rejects_unknown_part():
    with pytest.raises(ValueError):
        versioning.bump("1.0", "build")


def test_package_version_is_canonical_and_logged():
    v = assay.__version__
    assert versioning.normalize(v) == v
    with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
        assert _release().notes(f.read(), v), "CHANGELOG.md needs a section for %s" % v


def test_version_string_carries_version():
    assert assay.version_string().startswith("assay %s" % assay.__version__)


def test_release_dates_unreleased_section():
    r = _release()
    log = "# Changelog\n\n## Unreleased\n\n- fixed a thing\n\n## [1.1] - 2026-12-02\n\n- old\n"
    out = r.date_unreleased(log, "1.1.1", "2026-12-03")
    assert re.search(r"## Unreleased\n\n## \[1\.1\.1\] - 2026-12-03\n\n- fixed a thing", out)
    assert r.notes(out, "1.1.1") == "- fixed a thing"
    assert r.notes(out, "1.1") == "- old"


def test_release_refuses_empty_or_duplicate():
    r = _release()
    with pytest.raises(SystemExit):
        r.date_unreleased("## Unreleased\n\n## [1.1] - x\n- a\n", "1.1.1", "d")
    with pytest.raises(SystemExit):
        r.date_unreleased("## Unreleased\n- b\n## [1.1] - x\n- a\n", "1.1", "d")


def test_set_version_rewrites_only_the_version_line():
    r = _release()
    src = '"""doc"""\n__version__ = "1.1"\nX = "1.1"\n'
    out = r.set_version(src, "1.1.1")
    assert r.read_version(out) == "1.1.1"
    assert 'X = "1.1"' in out
