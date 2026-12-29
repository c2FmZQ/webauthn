#!/bin/bash -e
# This script runs the browser tests with chromedp in docker containers.

cd "$(dirname "$0")"

export CGO_ENABLED=0
export GOTOOLCHAIN="go$(<../.goversion)"

COMPOSE=(docker compose -f docker-compose-browser-tests.yaml)

BUILD="$(mktemp -d)"
cleanup() {
  rm -rf "${BUILD}"
  "${COMPOSE[@]}" down
}
trap cleanup EXIT

cp -r docroot "${BUILD}/docroot"
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "${BUILD}/docroot/"
GOOS=js GOARCH=wasm go test -c -o "${BUILD}/docroot/tests.wasm" ./browser
go test -c -o "${BUILD}/testserver" ./testserver
docker build -f Dockerfile -t webauthn-testserver "${BUILD}"

if "${COMPOSE[@]}" up --abort-on-container-exit --exit-code-from=devtest; then
  echo PASS
else
  echo FAIL
  exit 1
fi
