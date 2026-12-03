#!/usr/bin/env bash
# Create the signing key for the assay apt repository.
#
#   dev/apt-keygen.sh | gh secret set APT_GPG_PRIVATE_KEY --repo cylockholmes/assay
#
# The private key goes to stdout (so it can be piped straight into the repo
# secret and never lands on disk); everything else goes to stderr. The key
# is made in a throwaway keyring that is deleted on exit. It has no passphrase
# because CI signs unattended; it only signs a public package index, and the
# secret store holds it encrypted.
set -euo pipefail

command -v gpg >/dev/null || { echo "gpg not found (macOS: brew install gnupg)" >&2; exit 1; }
if [ -t 1 ]; then
  echo "refusing to print a private key to the terminal; pipe it, e.g." >&2
  echo "  dev/apt-keygen.sh | gh secret set APT_GPG_PRIVATE_KEY --repo cylockholmes/assay" >&2
  exit 1
fi

# A short path: gpg-agent sockets break on macOS's long $TMPDIR paths.
GNUPGHOME="$(mktemp -d /tmp/assay-gpg.XXXXXX)"
export GNUPGHOME
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT

gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-generate-key \
  "assay apt repository" ed25519 sign never >&2

fpr="$(gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')"
echo "created signing key $fpr" >&2
key="$(gpg --batch --armor --export-secret-keys "$fpr")"
[ -n "$key" ] || { echo "exporting the key failed" >&2; exit 1; }
printf '%s\n' "$key"
