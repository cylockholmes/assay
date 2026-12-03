"""assay - signal-first recon and triage."""

from __future__ import annotations

# The single source of truth for the release version. pyproject.toml reads this
# attribute (dynamic version), so it is set in exactly one place. It goes up
# with every merged revision - MAJOR.MINOR[.PATCH[.REVISION]], e.g. 1.0.0.1,
# 1.1.1, 1.2 (scheme in assay/versioning.py). Change it only with
# `python dev/release.py bump <part>`, which also dates CHANGELOG.md; CI
# fails a pull request that leaves it unchanged. Between releases, builds are
# told apart by the git commit appended at runtime (see version_string).
__version__ = "1.2.1.1"


def version_string() -> str:
    """Human-readable version for --version, the report and the journal, e.g.
    'assay 1.1 (c5268e5)' or 'assay 1.1 (c5268e5-dirty)'. Falls back to
    'assay 1.1' outside a git checkout. The git lookup lives in env.py (one of
    the few modules allowed to spawn a process); imported lazily so importing
    the package stays cheap and side-effect-free."""
    from assay import env
    build = env.git_build_meta()
    return "assay %s%s" % (__version__, " (%s)" % build if build else "")
