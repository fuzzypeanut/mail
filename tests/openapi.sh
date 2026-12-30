#!/usr/bin/env bash
# Validate answers that the service really gave (a file the service suite recorded) against the response schemas of
# mail.openapi.json, with the pinned Draft 2020-12 validator that tests/manifest.sh uses. tests/run.sh calls it.
set -euo pipefail
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
cd "$(dirname "$0")/.."
records=${1:?Usage: tests/openapi.sh RECORDED-ANSWERS.json [openapi_answers.py]}
check=${2:-openapi_conflicts.py}
docker run --rm --network bridge -e CHECK="$check" -v "$PWD:/mail:ro" -v "$records:/records.json:ro" "$python" sh -ec '
    pip install -q --disable-pip-version-check --no-cache-dir --require-hashes -r /mail/tests/manifest-requirements.lock >/dev/null
    python -B "/mail/tests/$CHECK" /mail/mail.openapi.json /records.json'
