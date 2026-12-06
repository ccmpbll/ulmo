#!/bin/sh
# Rebuild app/static/vendor/codemirror.js (CodeMirror 6, one IIFE file, window.CM) in a throwaway
# Node container, so the app keeps no build step. Versions come from package-lock.json.
#   ./tools/codemirror/build.sh          rebuild the bundle
#   ./tools/codemirror/build.sh --lock   refresh package-lock.json from package.json first
# CI runs the same esbuild command (tests.yml, job "codemirror-bundle") and fails if the result differs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
lock=""; [ "${1:-}" = "--lock" ] && lock=1
docker run --rm -e LOCK="$lock" -v "$here:/src" -v "$here/../../app/static/vendor:/out" -w /src node:22-alpine sh -c '
  if [ -n "$LOCK" ]; then npm install --package-lock-only --silent; fi
  cp package.json package-lock.json entry.js /tmp/ && cd /tmp && npm ci --silent &&
  npx esbuild entry.js --bundle --minify --format=iife --legal-comments=eof --outfile=/out/codemirror.js'
