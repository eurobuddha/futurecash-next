#!/usr/bin/env bash
# Build Future Cash into dist/Future Cash-<version>.mds.zip
# Reads the version from dapp.conf so it's the single source of truth.
set -euo pipefail
cd "$(dirname "$0")"

VERSION=$(python3 -c "import json; print(json.load(open('dapp.conf'))['version'])")
NAME=$(python3 -c "import json; print(json.load(open('dapp.conf'))['name'])")
[ -n "$VERSION" ] && [ -n "$NAME" ] || { echo "ERROR: no name/version in dapp.conf" >&2; exit 1; }

# Stamp the version everywhere it is user-visible, so dapp.conf stays the single source of truth.
# These drifted before (3.2.0 shipped with a "v3.1.21" footer), and the version is the first thing
# asked for in a bug report. Rewrites the working copy, so the repo never disagrees with dapp.conf.
sed -i '' -E "s/Future Cash v[0-9]+\.[0-9]+\.[0-9]+/Future Cash v${VERSION}/" index.html
sed -i '' -E "s/(own Minima node · )v[0-9]+\.[0-9]+\.[0-9]+/\1v${VERSION}/" USER-GUIDE.md
grep -q "Future Cash v${VERSION}" index.html || { echo "ERROR: version stamp failed in index.html" >&2; exit 1; }

OUT_DIR=dist
SLUG="futurecash"
OUT_FILE="${OUT_DIR}/${SLUG}-${VERSION}.mds.zip"
mkdir -p "$OUT_DIR"; rm -f "$OUT_FILE"

# service.js must be SELF-CONTAINED (the MDS service worker can't reliably load another
# file). Generate it by concatenating the shared ES5 core (guardian.js) with the entry
# (svc-main.js) — same pattern as maximizeSaver.
{ cat guardian.js; echo; cat svc-main.js; } > service.js
# ES5 GATE — this is the check that matters. guardian.js/svc-main.js run in the node's Nashorn/Rhino
# service engine: ONE arrow function, let/const or template literal and service.js fails to parse, the
# daemon never starts, and nothing tells the user — their stakes simply never get collected. `node
# --check` does NOT catch that (it happily accepts every ES6 construct), so it was never a guard at
# all. acorn --ecma5 is. ui.js runs in the page, where modern syntax is fine, so it keeps node --check.
ES5_FILES="service.js guardian.js svc-main.js"
for f in $ES5_FILES; do
  npx --yes acorn --ecma5 --silent "$f" || { echo "ERROR: $f is not valid ES5 — the service worker would fail to parse and the daemon would never start." >&2; exit 1; }
done
echo "ES5 OK: $ES5_FILES ($(wc -l < service.js | tr -d ' ') lines in service.js)"
node --check ui.js && echo "ui.js OK (page context — ES6 allowed)"

zip -q -r "$OUT_FILE" \
  dapp.conf icon.png index.html mds.js styles.css guardian.js service.js ui.js \
  -x ".*"

echo "Built: $OUT_FILE  ($(du -h "$OUT_FILE" | cut -f1))"
unzip -l "$OUT_FILE"
