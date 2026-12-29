#!/usr/bin/env bash
# PRD 0072: baseline and parity contract (MAIL-0072-01 inventory and assignments, MAIL-0072-02 protocol profiles and
# reference transcripts, MAIL-0072-03 compatibility classes, MAIL-0072-04 traceability), and the PRD 0093 E-4 checks: the
# Engine A rendering allow-list against that inventory, and the rendered fixtures against the allow-list. Everything runs in pinned containers; the host needs only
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
run /mail/tools/parity/test_fetch_metadata.py
echo "PASS metadata download self-tests: a briefly unavailable server is asked again, a wrong hash or a missing file never"
run /mail/tools/parity/check.py /mail --completion-gate
# MAIL-0072-02: synthetic native transcripts against the real profiles. Each refused fixture must be refused with the
# error named here, so that it cannot be refused for another reason (a changed format, say) and hide a gap.
fixtures=/mail/tools/parity/fixtures
conform() { run /mail/tools/parity/conformance.py /mail "$@"; }
refused() {
  local expected=$1 output status=0
  shift
  output=$(conform "$@") || status=$?
  if [ "$status" != 1 ] || ! printf '%s\n' "$output" | grep -q '^FAIL ' || ! printf '%s\n' "$output" | grep -qF -- "$expected"; then
    echo "FAIL conformance did not refuse with '$expected': $* (exit $status)" >&2; printf '%s\n' "$output" >&2; exit 1
  fi
}
conform smtp-ingress "$fixtures/native-smtp-ingress.pass.json"
conform imap "$fixtures/native-imap.pass.json"
conform imap "$fixtures/native-imap.pass.json" --selection "$fixtures/selection-imap.narrow.json"
refused "advertises ETRN, which profile smtp-ingress never advertises (D-5)" smtp-ingress "$fixtures/native-smtp-ingress.etrn.fail.json"
refused "advertises X-NOT-INVENTORIED, which is not in profile smtp-ingress (unassigned capability)" smtp-ingress "$fixtures/native-smtp-ingress.unassigned.fail.json"
refused "which the organization did not select" imap "$fixtures/native-imap.pass.json" --selection "$fixtures/selection-imap.too-narrow.json"
refused "X-NOT-INVENTORIED is outside the profile and cannot be selected" imap "$fixtures/native-imap.pass.json" --selection "$fixtures/selection-imap.outside.fail.json"
refused "FAIL unknown profile no-such-profile" no-such-profile "$fixtures/native-imap.pass.json"
refused "offers sign-in mechanism CRAM-MD5, which is never offered (D-6)" imap "$fixtures/native-imap.cram-md5.fail.json"
refused "offers sign-in mechanism UNREGISTERED-MECHANISM, which no assignment allows (unassigned mechanism)" imap "$fixtures/native-imap.unregistered-mechanism.fail.json"
refused "offers sign-in mechanism plain, which no assignment allows (unassigned mechanism)" imap "$fixtures/native-imap.lowercase-mechanism.fail.json"
refused "not a native transcript: it needs exactly the fields advertised, authenticated, mechanisms, profile, tls; missing: mechanisms" imap "$fixtures/native-imap.no-mechanisms-field.fail.json"
refused "unknown: capabilities_extra" imap "$fixtures/native-imap.unknown-field.fail.json"
refused "inconsistent: advertises AUTH= for [] but lists the mechanisms [PLAIN]" imap "$fixtures/native-imap.auth-mismatch.fail.json"
refused "inconsistent: lists sign-in mechanisms without advertising AUTH" smtp-ingress "$fixtures/native-smtp-ingress.mechanisms-without-auth.fail.json"
refused "inconsistent: advertises AUTH but lists no sign-in mechanism" smtp-ingress "$fixtures/native-smtp-ingress.auth-without-mechanisms.fail.json"
refused "inconsistent: advertises STARTTLS inside TLS" imap "$fixtures/native-imap.starttls-inside-tls.fail.json"
refused "inconsistent: advertises IDLE more than once" imap "$fixtures/native-imap.duplicate.fail.json"
refused "cannot be read as JSON" imap "$fixtures/native-imap.truncated.fail.json"
refused "says it is for profile 'smtp-ingress', but is checked against profile imap" imap "$fixtures/native-smtp-ingress.pass.json"
echo "PASS conformance fixtures: 3 accepted; 17 refused, each with its own error (capabilities: excluded, unassigned, not selected, selection outside the profile, unknown profile; sign-in mechanisms: excluded, unassigned, wrong case; fields: missing, unknown, AUTH= mismatch, mechanisms without AUTH, AUTH without mechanisms, STARTTLS inside TLS, duplicate, unreadable, another profile)"
# PRD 0093 E-4. First half: every identifier on the Engine A rendering allow-list (parity/engine-a-allow-list.json) is
# in the inventory. Second half: the rendered configuration of every settings fixture (the expected trees of
# tests/engine/render-fixtures, which the unit tests hold byte for byte to what the renderer writes) is read in each
# program's own syntax and sets or names nothing outside the list. The self-tests include a deliberately unknown
# identifier and, for each program, rendered text with an identifier that is not listed; each must fail.
run /mail/tools/parity/test_engine_allow_list.py
echo "PASS allow-list checker self-tests: an identifier that is not in the inventory, and rendered configuration that sets one outside the list, are refused"
rendered=()
for tree in tests/engine/render-fixtures/*/expected; do rendered+=(--rendered "/mail/$tree"); done
[ "${#rendered[@]}" -ge 6 ] || { echo "FAIL fewer than three rendered fixtures in tests/engine/render-fixtures" >&2; exit 1; }
run /mail/tools/parity/engine_allow_list.py /mail "${rendered[@]}"
if [ "${1:-}" != --no-reproduce ]; then
  bash tools/parity-inventory.sh --check
  # PRD 0093 licence gate evidence: the licence inventory of the three pinned Engine A images. It records, it approves nothing.
  bash tools/engine-licences.sh --check
fi
