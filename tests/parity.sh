#!/usr/bin/env bash
# PRD 0072 traceability (MAIL-0072-01 inventory, structural half of MAIL-0072-04) and the PRD 0093 E-4 checks: the
# Engine A rendering allow-list against that inventory, and the rendered fixtures against the allow-list. Everything
# runs in pinned containers; the host needs only Docker and bash.
#   bash tests/parity.sh              checker self-tests, the traceability checker, and the reproducibility check
#   bash tests/parity.sh --no-reproduce   skip regenerating the inventory and the PRD 0093 licence inventory from the
#                                         pinned reference images
# The checker prints COUNT and GATE lines. GATE items (the PRD 0072 completion gate) are reported, not enforced here.
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
case ${1:-} in "" | --no-reproduce) ;; *) echo "usage: bash tests/parity.sh [--no-reproduce]" >&2; exit 2 ;; esac
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/test_check.py
echo "PASS traceability checker self-tests"
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/test_engine_licences.py
echo "PASS licence inventory self-tests: an image that differs from the baseline pins is refused"
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/check.py /mail
# PRD 0093 E-4. First half: every identifier on the Engine A rendering allow-list (parity/engine-a-allow-list.json) is
# in the inventory. Second half: the rendered configuration of every settings fixture (the expected trees of
# tests/engine/render-fixtures, which the unit tests hold byte for byte to what the renderer writes) is read in each
# program's own syntax and sets or names nothing outside the list. The self-tests include a deliberately unknown
# identifier and, for each program, rendered text with an identifier that is not listed; each must fail.
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/test_engine_allow_list.py
echo "PASS allow-list checker self-tests: an identifier that is not in the inventory, and rendered configuration that sets one outside the list, are refused"
rendered=()
for tree in tests/engine/render-fixtures/*/expected; do rendered+=(--rendered "/mail/$tree"); done
[ "${#rendered[@]}" -ge 6 ] || { echo "FAIL fewer than three rendered fixtures in tests/engine/render-fixtures" >&2; exit 1; }
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/engine_allow_list.py /mail "${rendered[@]}"
if [ "${1:-}" != --no-reproduce ]; then
  bash tools/parity-inventory.sh --check
  # PRD 0093 licence gate evidence: the licence inventory of the three pinned Engine A images. It records, it approves nothing.
  bash tools/engine-licences.sh --check
fi
