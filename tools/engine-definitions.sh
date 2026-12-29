#!/usr/bin/env bash
# Regenerates the Engine A deployment definitions under deploy/engine-a (PRD 0093 E-34) from the engine image lock,
# parity/engine-images.json, and the recorded hardening profile, deploy/engine-a/hardening.json. The Compose file and
# the chart are never edited by hand: bash tests/engine.sh fails when they differ from what this writes. Nothing is
# built, pulled apart from the pinned Python image, pushed or started.
#
#   bash tools/engine-definitions.sh           regenerate deploy/engine-a
#   bash tools/engine-definitions.sh --check   fail if the committed files differ, or depart from the profile
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
case ${1:-write} in
  write) docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/mail:ro" -v "$PWD/deploy/engine-a:/out" "$python" \
           python -I -B /mail/tools/engine/definitions.py generate /mail /out ;;
  --check) docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/mail:ro" "$python" \
             python -I -B /mail/tools/engine/definitions.py check /mail ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac
