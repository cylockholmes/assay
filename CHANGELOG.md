# Changelog

Every merged revision raises the version. Numbers are
`MAJOR.MINOR[.PATCH[.REVISION]]`, with trailing zeros left off past
`MAJOR.MINOR`:

| Bump | Example | For |
|---|---|---|
| `major` | 1.2 → 2.0 | breaks how assay is driven or what it writes |
| `minor` | 1.1.1 → 1.2 | a new feature or behaviour change |
| `patch` | 1.1 → 1.1.1 | a bug fix |
| `revision` | 1.0 → 1.0.0.1 | anything smaller: docs, wording, packaging, CI |

Add notes under **Unreleased** as you work, then run
`python dev/release.py bump <part>` to give them a number. Merging to
`main` tags the commit `v<version>`.

## Unreleased

## [1.2.1.2] - 2026-12-03

### Fixed

- `dev/apt-keygen.sh` works on macOS (short GNUPGHOME path, loopback pinentry), refuses to print the key to a terminal, and fails instead of emitting an empty key.

## [1.2.1.1] - 2026-12-03

### Added

- Debian package: `debian/` plus `dev/build-deb.sh` build `assay_<version>_all.deb`. `release-deb.yml` builds it for each version tag, attaches it to the release and publishes it to a signed apt repository on GitHub Pages, so `sudo apt install assay` works (README: install with apt). `dev/apt-keygen.sh` makes the signing key.

## [1.2.1] - 2026-12-03

### Fixed

- `assay mission --version` prints the version and exits; it used to be passed to the scan and fail.

### Changed

- README: start-menu questions and their defaults, mission mode's up-front questions, current version example.

## [1.2] - 2026-12-02

### Changed

- Every question in the start menu shows its default as `[default: X]`, and Enter takes it: the codename, each scan option, the API-key prompts and the yes/no confirmations.
- Mission mode asks all of its questions up front, before anything runs: the codename, whether to take landing-page screenshots, and the scan's start menu. The answers go to the scan as flags, so it asks nothing mid-run. `-n/--codename`, other flags, `--quiet`, `--no-prompt` and a missing terminal skip the questions as before.

## [1.1] - 2026-12-02

### Added
- Versioning that goes up with every revision: `assay/versioning.py` (the
  scheme), `dev/release.py` (`bump`, `check`, `notes`), this changelog, a
  CI check that fails a pull request which does not raise the version, and a
  workflow that tags each new version on `main`.
- Mission write-ups name the exact assay build (`v1.1 (abc1234)`), like
  `--version`, the report footer and the journal already did.

## [1.0] - 2026-12-02

Everything up to and including pull request #16 shipped as 1.0.0, before
versions were bumped per revision. Highlights:

- Mission mode (`assay mission`): takes the same arguments as `assay scan`,
  runs the scan in the terminal, holds katana to the target and writes a
  numbered mission write-up in neutral wording; mission mode as its own
  flow (#11, #12, #13, #15, #16).
- Kali fixes: scope never widens, loopback is never in scope, smoother
  install (#10); redirects and crawls kept in scope, bare client name
  redacted, Go tools pinned (#9).
- Hardened AI command gate, infra requests and report credentials (#8).
- Published as `assay-recon`, CI on Python 3.11–3.14, public tests (#7).
- Scanning behind a login through Burp with a session canary; Google API key
  verification; active service confirmation; pause and resume; Slack
  notifications; Netlas seeding; the AI loop and verifiable tool-run ledger.
