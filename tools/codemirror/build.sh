#!/bin/sh
# Rebuild app/static/vendor/codemirror.js (CodeMirror 6, one IIFE file, window.CM) with Docker,
# so the app keeps no build step. Versions come from package-lock.json; the image from Dockerfile.
#   ./tools/codemirror/build.sh          rebuild the bundle
#   ./tools/codemirror/build.sh --lock   refresh package-lock.json from package.json first
# CI builds the same Dockerfile (tests.yml, job "codemirror-bundle") and fails if the result differs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image=$(sed -n 's/^FROM //p' "$here/Dockerfile")
if [ "${1:-}" = "--lock" ]; then
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$here:/src" -w /src "$image" npm install --package-lock-only --silent
fi
docker build -q -t ulmo-codemirror "$here" >/dev/null
docker run --rm ulmo-codemirror cat /b/codemirror.js > "$here/../../app/static/vendor/codemirror.js"
