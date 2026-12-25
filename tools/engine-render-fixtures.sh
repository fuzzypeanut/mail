#!/usr/bin/env bash
# Writes the expected trees of tests/engine/render-fixtures again from their settings.json, with the renderer itself
# (PRD 0093 order step 8, piece 8b). Run it after a deliberate change of the template, read the diff, and commit it:
# the unit tests fail while a tree differs from what the renderer writes, and tests/parity.sh and tests/engine-render.sh
# check the committed trees. Everything runs in the pinned build image of the Dockerfile; the host needs only Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
image=$(docker build -q --target build .)
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -e MAIL_RENDER_FIXTURES=write -e CARGO_TARGET_DIR=/tmp/target \
  -v "$PWD/src:/src/src:ro" -v "$PWD/tests/engine/render-fixtures:/src/tests/engine/render-fixtures" \
  -v "$PWD/deploy/engine-a/hardening.json:/src/deploy/engine-a/hardening.json:ro" "$image" \
  sh -c 'cp -r /src/target /tmp/target && CC=musl-gcc cargo test --offline --target "$(uname -m)-unknown-linux-musl" --locked --release engine::a::render -- --test-threads 1'
git status --short tests/engine/render-fixtures
