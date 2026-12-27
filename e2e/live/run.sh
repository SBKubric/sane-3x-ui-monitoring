#!/bin/sh
# Run from any directory; fresh project on every invocation, no .env inputs.
set -eu
cd "$(dirname "$0")/.."
[ "$#" -le 1 ] || exit 2
case ${1:-} in
  --check|'') ;;
  *) echo "usage: sh e2e/live/run.sh [--check]" >&2; exit 2 ;;
esac
project="m95-$(node -p 'require("node:crypto").randomBytes(8).toString("hex")')"
compose() {
  docker compose -p "$project" --env-file /dev/null --profile live \
    -f docker-compose.yml -f live/compose.yml "$@"
}
sh -n live/start-panel.sh
compose config --format json | node live/verify-compose.mjs
npm ci --ignore-scripts --no-audit --no-fund
node_modules/.bin/tsc --noEmit
node_modules/.bin/playwright test -c live/playwright.config.ts checks.test.ts
node_modules/.bin/playwright test -c live/playwright.config.ts panel.spec.ts --list
node --test live/runner-check.mjs
if [ "${1:-}" = --check ]; then exit 0; fi

# A disconnected `compose run` can leave a running one-off that `down`
# skips. Match our exact name AND both Compose labels, remove by full ID.
browser="$project-browser"
browser_started=false
remove_browser() {
  id=$(docker container ls -aq --no-trunc \
    --filter "label=com.docker.compose.project=$project" \
    --filter 'label=com.docker.compose.service=playwright' \
    --filter "name=^/$browser$") || return 1
  [ -n "$id" ] || return 0
  case $id in *[!0-9a-f]*) return 1 ;; esac
  [ "${#id}" -eq 64 ] && docker container rm -f "$id"
}
cleanup() {
  result=$?
  trap - EXIT
  trap '' INT TERM HUP
  failed=0
  if "$browser_started"; then remove_browser || failed=1; fi
  compose down -v --rmi local || failed=1
  if [ "$failed" -ne 0 ]; then echo "Incomplete cleanup: $project" >&2; fi
  if [ "$result" -ne 0 ]; then exit "$result"; fi
  exit "$failed"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# Do not let Compose parallelise the three Go builds. Fetch the browser
# before registration starts: a pending request only lasts five minutes.
for service in panel mon-server mon-client; do compose build "$service"; done
compose pull playwright
compose up -d --no-build --wait --wait-timeout 120 panel mon-server mon-client
browser_started=true
compose run --name "$browser" --no-deps -T playwright
