#!/usr/bin/env bash
# Records the hashes of the files the hosting engine's agent is built from (Cargo.toml, Cargo.lock, Dockerfile and its
# sources) in parity/engine-images.json again (PRD 0093 E-34). Run it after a change of any of them, a dependency or
# Mail's version included, and commit the result: tests/engine.sh fails first of all while they differ. The host needs only Docker.
#   bash tools/engine-agent-inputs.sh           write them
#   bash tools/engine-agent-inputs.sh --check   only compare
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
case ${1:-} in "") mode=rw write=--write ;; --check) mode=ro write= ;; *) echo "usage: bash tools/engine-agent-inputs.sh [--check]" >&2; exit 2 ;; esac
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/mail:$mode" "$python" python -I -B /mail/tools/engine/images.py agent-inputs /mail $write
