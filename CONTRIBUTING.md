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

## Releasing the apt package

Nothing to do per release: when a merge to `main` raises the version,
`tag-version.yml` tags it and starts `release-deb.yml`, which builds
`assay_<version>_all.deb` in a Debian container, smoke-tests it, attaches it to
that tag's GitHub release (as a draft if none exists, so PyPI publishing stays
a deliberate step), and adds it to the signed apt repository on the `gh-pages`
branch. Build one locally with `dev/build-deb.sh` (needs `debhelper`,
`dh-python`, `pybuild-plugin-pyproject`, `python3-setuptools` >= 77, `fakeroot`).
The package metadata is in `debian/`; its version is `__version__`, and
`debian/changelog` is generated, not committed.

One-time setup (repository owner):

1. Make the signing key and store it as a repository secret. The private key
   is piped straight into the secret and never written to disk:

   ```bash
   cd "$(git rev-parse --show-toplevel)"   # run from the repo root
   dev/apt-keygen.sh | gh secret set APT_GPG_PRIVATE_KEY --repo cylockholmes/assay
   ```

   Needs `gpg` (macOS: `brew install gnupg`). Check the secret is not empty:
   `gh secret list --repo cylockholmes/assay` shows its update time.

2. Run the workflow once so `gh-pages` exists: Actions > Release deb > Run
   workflow, with the latest `v*` tag as the ref.
3. Settings > Pages > Source: **Deploy from a branch**, branch `gh-pages`,
   folder `/ (root)`.

Without the secret the workflow still builds the `.deb` and attaches it to the
release; only the apt repository step is skipped (with a warning).

## Guidelines

- Every subprocess call is an argv list; never use `shell=True`.
- New detections must require a content match, never a port or status code alone.
- Every detection test should assert both directions: it fires on the real
  condition and stays silent on the benign lookalike.
- Tests and comments must use synthetic data (`example.com`, `203.0.113.x`).
- Declare an honest `impact_class` (`passive`, `read`, `probe`, `mutating`) on every module.
- Checks stop at proof: demonstrate the primitive, never exercise it.
