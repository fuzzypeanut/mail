#!/usr/bin/env bash
# PRD 0094 H-2: the record of the audited Mailhold snapshot, and the checks an import of it must pass. No Mailhold
# source is in this repository; until the owner's sign-off and licence grant are recorded (PRD 0094, "Before any
# source import"), a directory engine-b/ fails this check. Runs in the pinned Python container; the host needs Docker,
# bash and git.
#   bash tests/mailhold.sh
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run() { docker run --rm --network none -v "$PWD:/mail:ro" -v "$work:/work:ro" "$python" python -I -B "$@"; }
run /mail/tools/mailhold/test_snapshot.py
echo "PASS snapshot checker self-tests: a changed, added or missing file, an unmet gate, an agent's sign-off and a reference from outside are refused"
run /mail/tools/test_licenses.py
echo "PASS licence expression self-tests: brackets are honoured, and an expression that can not be read is not acceptable"
if [ -e engine-b ]; then
  # Every commit that touches the quarantine, with its author and its sign-offs. A shallow clone can not show them all.
  [ "$(git rev-parse --is-shallow-repository)" = false ] || { echo "FAIL the history is shallow: the commits that touch engine-b/quarantine can not be listed" >&2; exit 1; }
  git log --format='%H%x09%an <%ae>%x09%(trailers:key=Signed-off-by,valueonly,separator=%x09)' -- engine-b/quarantine >"$work/commits"
  run /mail/tools/mailhold/snapshot.py check /mail --commits /work/commits
else
  run /mail/tools/mailhold/snapshot.py check /mail
fi
