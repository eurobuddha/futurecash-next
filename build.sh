#!/usr/bin/env bash
# Build Future Cash into dist/Future Cash-<version>.mds.zip
# Reads the version from dapp.conf so it's the single source of truth.
set -euo pipefail
cd "$(dirname "$0")"

VERSION=$(python3 -c "import json; print(json.load(open('dapp.conf'))['version'])")
NAME=$(python3 -c "import json; print(json.load(open('dapp.conf'))['name'])")
[ -n "$VERSION" ] && [ -n "$NAME" ] || { echo "ERROR: no name/version in dapp.conf" >&2; exit 1; }

OUT_DIR=dist
SLUG="futurecash"
OUT_FILE="${OUT_DIR}/${SLUG}-${VERSION}.mds.zip"
mkdir -p "$OUT_DIR"; rm -f "$OUT_FILE"

# service.js must be SELF-CONTAINED (the MDS service worker can't reliably load another
# file). Generate it by concatenating the shared ES5 core (guardian.js) with the entry
# (svc-main.js) — same pattern as maximizeSaver.
{ cat guardian.js; echo; cat svc-main.js; } > service.js
node --check service.js && echo "service.js OK ($(wc -l < service.js | tr -d ' ') lines)"
node --check guardian.js && node --check ui.js && echo "guardian.js + ui.js OK"

zip -q -r "$OUT_FILE" \
  dapp.conf favicon.svg index.html mds.js styles.css guardian.js service.js ui.js \
  -x ".*"

echo "Built: $OUT_FILE  ($(du -h "$OUT_FILE" | cut -f1))"
unzip -l "$OUT_FILE"
