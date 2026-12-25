#!/usr/bin/env bash
# PRD 0072 traceability (MAIL-0072-01 inventory, structural half of MAIL-0072-04) and the PRD 0093 E-4 check of the
# Engine A rendering allow-list against that inventory. Everything runs in pinned containers; the host needs only Docker
# and bash.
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
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/test_fetch_metadata.py
echo "PASS metadata download self-tests: a briefly unavailable server is asked again, a wrong hash or a missing file never"
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/check.py /mail
# PRD 0093 E-4, first half: every identifier on the Engine A rendering allow-list (parity/engine-a-allow-list.json) is
# in the inventory. The self-tests include a deliberately unknown identifier, which must fail. The second half, that
# rendered configuration sets nothing outside the list, belongs to order step 8 and is not here.
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/test_engine_allow_list.py
echo "PASS allow-list checker self-tests: an identifier that is not in the inventory is refused"
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tools/parity/engine_allow_list.py /mail
if [ "${1:-}" != --no-reproduce ]; then
  bash tools/parity-inventory.sh --check
  # PRD 0093 licence gate evidence: the licence inventory of the three pinned Engine A images. It records, it approves nothing.
  bash tools/engine-licences.sh --check
fi
