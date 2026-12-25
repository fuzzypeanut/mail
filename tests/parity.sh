#!/usr/bin/env bash
# PRD 0072: baseline and parity contract (MAIL-0072-01 inventory and assignments, MAIL-0072-02 protocol profiles and
# reference transcripts, MAIL-0072-03 compatibility classes, MAIL-0072-04 traceability), and the PRD 0093 E-4 check of
# the Engine A rendering allow-list against that inventory. Everything runs in pinned containers; the host needs only
# Docker and bash.
#   bash tests/parity.sh              self-tests, the traceability checker with the completion gate enforced, the
#                                     conformance fixtures, the allow-list check, and the reproducibility check
#   bash tests/parity.sh --no-reproduce   skip regenerating the inventory, the reference transcripts and the PRD 0093
#                                         licence inventory from the pinned reference images
# The checker prints COUNT and GATE lines. A non-zero GATE count (the PRD 0072 completion gate) fails.
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
case ${1:-} in "" | --no-reproduce) ;; *) echo "usage: bash tests/parity.sh [--no-reproduce]" >&2; exit 2 ;; esac
run() { docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B "$@"; }
run /mail/tools/parity/test_check.py
echo "PASS traceability checker self-tests"
run /mail/tools/parity/test_assign.py
echo "PASS assignment self-tests: an identifier without a rule and a malformed rule are refused"
run /mail/tools/parity/test_conformance.py
echo "PASS conformance self-tests: a listener beyond its profile and a cut reference transcript are refused"
run /mail/tools/parity/test_engine_licences.py
echo "PASS licence inventory self-tests: an image that differs from the baseline pins is refused"
run /mail/tools/parity/check.py /mail --completion-gate
# MAIL-0072-02: synthetic native transcripts against the real profiles. A *.fail.json fixture must be refused.
fixtures=/mail/tools/parity/fixtures
conform() { run /mail/tools/parity/conformance.py /mail "$@"; }
refused() {
  local output status=0
  output=$(conform "$@") || status=$?
  if [ "$status" != 1 ] || ! printf '%s\n' "$output" | grep -q '^FAIL '; then
    echo "FAIL conformance did not refuse: $* (exit $status)" >&2; printf '%s\n' "$output" >&2; exit 1
  fi
}
conform smtp-ingress "$fixtures/native-smtp-ingress.pass.json"
conform imap "$fixtures/native-imap.pass.json"
conform imap "$fixtures/native-imap.pass.json" --selection "$fixtures/selection-imap.narrow.json"
refused smtp-ingress "$fixtures/native-smtp-ingress.etrn.fail.json"
refused smtp-ingress "$fixtures/native-smtp-ingress.unassigned.fail.json"
refused imap "$fixtures/native-imap.cram-md5.fail.json"
refused imap "$fixtures/native-imap.pass.json" --selection "$fixtures/selection-imap.too-narrow.json"
refused imap "$fixtures/native-imap.pass.json" --selection "$fixtures/selection-imap.outside.fail.json"
refused imap "$fixtures/native-smtp-ingress.pass.json"
refused no-such-profile "$fixtures/native-imap.pass.json"
echo "PASS conformance fixtures: 3 accepted; 7 refused (excluded capability, unassigned capability, excluded mechanism, not selected, selection outside the profile, wrong profile, unknown profile)"
# PRD 0093 E-4, first half: every identifier on the Engine A rendering allow-list (parity/engine-a-allow-list.json) is
# in the inventory. The self-tests include a deliberately unknown identifier, which must fail. The second half, that
# rendered configuration sets nothing outside the list, belongs to order step 8 and is not here.
run /mail/tools/parity/test_engine_allow_list.py
echo "PASS allow-list checker self-tests: an identifier that is not in the inventory is refused"
run /mail/tools/parity/engine_allow_list.py /mail
if [ "${1:-}" != --no-reproduce ]; then
  bash tools/parity-inventory.sh --check
  # PRD 0093 licence gate evidence: the licence inventory of the three pinned Engine A images. It records, it approves nothing.
  bash tools/engine-licences.sh --check
fi
