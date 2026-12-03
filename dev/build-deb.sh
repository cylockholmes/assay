#!/usr/bin/env bash
# Build the assay .deb into dist/.
#
#   dev/build-deb.sh
#
# Needs: build-essential debhelper dh-python pybuild-plugin-pyproject
#        python3-all python3-setuptools (>= 77) python3-wheel fakeroot
#
# The Debian version is __version__ from assay/__init__.py, so it never drifts
# from the Python version. debian/changelog is generated from it here and is
# not committed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(python3 dev/release.py current)"
DATE="$(git log -1 --format=%aD 2>/dev/null || date -R)"

cat > debian/changelog <<LOG
assay (${VERSION}) unstable; urgency=medium

  * Release ${VERSION}. See CHANGELOG.md for the notes.

 -- Joshua Krizek <59066407+cylockholmes@users.noreply.github.com>  ${DATE}
LOG

dpkg-buildpackage -us -uc -b ${DPKG_BUILDPACKAGE_FLAGS:-}

mkdir -p dist
mv -f "../assay_${VERSION}_all.deb" dist/
echo "built dist/assay_${VERSION}_all.deb"
