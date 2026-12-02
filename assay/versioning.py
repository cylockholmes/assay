"""The release numbering scheme: every merged revision gets a higher number.

A version has up to four dot-separated parts, MAJOR.MINOR.PATCH.REVISION, and
trailing zeros past MAJOR.MINOR are left off, so the numbers read the way they
are said out loud:

    1.0  ->  1.0.0.1  (revision: a small tweak - docs, wording, packaging)
    1.1  ->  1.1.1    (patch: a bug fix)
    1.1.1 -> 1.2      (minor: a new feature or behaviour change)
    1.2  ->  2.0      (major: breaks how assay is driven or what it writes)

Bumping a part resets every part to its right, so 1.1.1.3 -> 1.2. Every form
is a valid PEP 440 release, so pip and PyPI order them correctly (1.2 is the
same version as 1.2.0, and 1.0.0.1 sorts after 1.0).

Pure functions only: no I/O, no imports beyond the standard library, so the
release script, CI and the tests can all use it without installing anything.
"""

from __future__ import annotations

import re

PARTS = ("major", "minor", "patch", "revision")

_VERSION_RE = re.compile(r"^\d+(\.\d+){1,3}$")


def parse(version: str) -> tuple[int, int, int, int]:
    """'1.2' -> (1, 2, 0, 0); '1.0.0.1' -> (1, 0, 0, 1). Raises ValueError on
    anything that is not two to four dot-separated non-negative integers."""
    v = version.strip()
    if v[:1] in ("v", "V"):
        v = v[1:]
    if not _VERSION_RE.match(v):
        raise ValueError("not a MAJOR.MINOR[.PATCH[.REVISION]] version: %r" % version)
    nums = [int(x) for x in v.split(".")]
    nums += [0] * (4 - len(nums))
    return tuple(nums)  # type: ignore[return-value]


def render(nums: tuple[int, ...]) -> str:
    """(1, 2, 0, 0) -> '1.2'; (1, 0, 0, 1) -> '1.0.0.1'. Always keeps at least
    MAJOR.MINOR."""
    parts = list(nums) + [0] * (4 - len(nums))
    while len(parts) > 2 and parts[-1] == 0:
        parts.pop()
    return ".".join(str(n) for n in parts)


def normalize(version: str) -> str:
    """Canonical spelling: '1.0.0' -> '1.0', 'v1.2.0' -> '1.2'."""
    return render(parse(version))


def bump(version: str, part: str) -> str:
    """Raise one part by one and zero every part after it."""
    if part not in PARTS:
        raise ValueError("part must be one of %s, not %r" % (", ".join(PARTS), part))
    nums = list(parse(version))
    i = PARTS.index(part)
    nums[i] += 1
    for j in range(i + 1, 4):
        nums[j] = 0
    return render(tuple(nums))


def is_newer(candidate: str, current: str) -> bool:
    """True when candidate is strictly higher than current."""
    return parse(candidate) > parse(current)
