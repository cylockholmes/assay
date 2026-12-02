# Contributing to assay

## Setup

```bash
git clone https://github.com/cylockholmes/assay.git
cd assay
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
git config core.hooksPath .githooks
```

The pre-commit hook blocks real target data (public IPs, `.gov`/`.mil` hosts,
and any term in `.githooks/forbidden-terms.txt`).

## Before opening a pull request

```bash
ruff check assay
python -m pytest tests/
assay --version && assay modules
```

## Versioning

Every pull request raises the version; CI fails one that does not. Note the
change under **Unreleased** in `CHANGELOG.md`, then pick the part to bump:

```bash
python dev/release.py bump minor      # new feature or behaviour: 1.1.1 -> 1.2
python dev/release.py bump patch      # bug fix: 1.1 -> 1.1.1
python dev/release.py bump revision   # docs, wording, CI: 1.1 -> 1.1.0.1
python dev/release.py bump major      # breaks usage or output: 1.2 -> 2.0
```

That rewrites `__version__` in `assay/__init__.py` (the only place the version
lives) and dates the changelog section. Merging to `main` tags the commit
`v<version>`; publishing to PyPI is a separate step, done by creating a GitHub
release from that tag. Dependabot PRs and PRs labelled `skip-version` are
exempt from the check.

## Guidelines

- Every subprocess call is an argv list; never use `shell=True`.
- New detections must require a content match, never a port or status code alone.
- Every detection test should assert both directions: it fires on the real
  condition and stays silent on the benign lookalike.
- Tests and comments must use synthetic data (`example.com`, `203.0.113.x`).
- Declare an honest `impact_class` (`passive`, `read`, `probe`, `mutating`) on every module.
- Checks stop at proof: demonstrate the primitive, never exercise it.
