#!/usr/bin/env bash
# Oracle transcripts (PRD 0094 H-3, the seed of the PRD 0093 conformance harness): the cases of the Mailhold audit, run
# against a target that an adapter starts, and compared with what the pinned Postfix and Dovecot oracles did when the
# expectations were recorded. The only adapter is the oracle's. No Mailhold code is here or is needed.
#   bash tests/transcripts.sh [CASE ...]            run the cases (all by default) and compare
#   bash tests/transcripts.sh --record [CASE ...]   run against the oracle and write tests/engine/transcripts/expected/
#   bash tests/transcripts.sh --list                the case names
# TRANSCRIPTS_ADAPTER names another adapter (see tests/engine/transcripts/README.md); TRANSCRIPTS_KILL_CYCLES sets the
# number of kill cycles of the kill-burst case (2; the audit used 4).
# Everything runs in pinned containers on an isolated network with no published port; the host needs only Docker and bash.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
suite=$PWD/tests/engine/transcripts
adapter=${TRANSCRIPTS_ADAPTER:-$suite/adapters/oracle.sh}
record=
case ${1:-} in
  --record) record=1; shift ;;
  --list) sed -n 's/^@case("\(.*\)")$/\1/p' "$suite/cases.py"; exit 0 ;;
  -*) echo "usage: bash tests/transcripts.sh [--record | --list] [CASE ...]" >&2; exit 2 ;;
esac
for name in "$@"; do
  grep -qxF "@case(\"$name\")" "$suite/cases.py" || { echo "unknown case: $name (bash tests/transcripts.sh --list)" >&2; exit 2; }
done

docker run --rm --network none -v "$suite:/suite:ro" "$python" python -I -B /suite/test_compare.py
echo "PASS comparison self-tests"
docker run --rm --network none -v "$suite:/suite:ro" "$python" python -I -B /suite/test_timing.py
echo "PASS timing self-tests"
docker run --rm --network none -v "$suite:/suite:ro" "$python" python -I -B /suite/test_hardening.py
echo "PASS hardening regression tests"
adapter_file=$(realpath -e -- "$adapter")

work=$(mktemp -d "${TMPDIR:-/tmp}/mail-transcripts.XXXXXXXX")
export TRANSCRIPTS_ID="mail-transcripts-$(basename "$work" | cut -d . -f 2 | tr '[:upper:]' '[:lower:]')"
export TRANSCRIPTS_STATE=$work
mkdir "$work/ctl" "$work/out"
control=
cleanup() {
  status=$?
  [ -n "$control" ] && { touch "$work/ctl/stop"; wait "$control" 2>/dev/null || true; }
  if [ "$status" != 0 ]; then
    echo "--- the adapter's messages and the target's last log lines"
    cat "$work/adapter.log" 2>/dev/null || true
    bash "$adapter" logs 40 || true
  fi
  bash "$adapter" down || true
  rm -rf -- "$work"
}
trap cleanup EXIT

bash "$adapter" up
unset TARGET_NAME TARGET_BOUND_E16   # only the adapter's file sets them, not the caller's environment
# shellcheck disable=SC1091
. "$work/target.env"
echo "PASS the target is up: ${TARGET_NAME:-}"
# 0093 E-16 binds every target but the oracle, and no target can exempt itself. Whether this one is the oracle is
# decided from its identity by the comparison code: the name, together with the bytes of the adapter file started
# above. What the adapter declares must agree; a target that is not the oracle and declares false, or another adapter
# under the oracle's name, stops the run here.
identity=(--target "${TARGET_NAME:-}" --bound-e16 "${TARGET_BOUND_E16:-}" --adapter /adapter)
docker run --rm --network none -v "$suite:/suite:ro" -v "$adapter_file:/adapter:ro" "$python" \
  python -I -B /suite/compare.py --binding "${identity[@]}"

# The cases ask for a kill, a restart or an account change by leaving a request in $work/ctl. The client container has
# no access to Docker. Only these verbs, with an argument of these shapes, reach the adapter.
serve() {
  set +e
  while [ ! -e "$work/ctl/stop" ]; do
    for request in "$work"/ctl/req.*; do
      [ -e "$request" ] || continue
      n=${request##*/req.}
      read -r verb argument extra <"$request"
      rm -f "$request"
      case "$verb ${argument:-}" in
        "kill transport" | "kill store" | "kill all" | "restart transport" | "restart store" | "restart all" | "settle ") ;;
        "queued "*) [[ $argument =~ ^[a-z0-9.-]+$ ]] || verb= ;;
        "disable "* | "revoke "*) [[ $argument =~ ^[a-z0-9.-]+@[a-z0-9.-]+$ ]] || verb= ;;
        *) verb= ;;
      esac
      if [ -n "$verb" ] && [ -z "${extra:-}" ]; then
        # shellcheck disable=SC2086
        output=$(bash "$adapter" "$verb" $argument 2>>"$work/adapter.log"); code=$?
      else
        output="the runner refused this request"; code=64
      fi
      printf '%s\n%s\n' "$code" "$output" >"$work/ctl/answer.$n"
      mv "$work/ctl/answer.$n" "$work/ctl/rsp.$n"
    done
    sleep 0.1
  done
}
serve &
control=$!

docker run --rm --name "$TRANSCRIPTS_ID-client" --network "$TARGET_NETWORK" --user "$(id -u):$(id -g)" --env-file "$work/target.env" \
  -e TRANSCRIPTS_KILL_CYCLES="${TRANSCRIPTS_KILL_CYCLES:-}" -e TRANSCRIPTS_KILL_PLAN="${TRANSCRIPTS_KILL_PLAN:-}" \
  -v "$suite:/suite:ro" -v "$work/ctl:/ctl" -v "$work/out:/out" "$python" python -I -B /suite/run.py "$@"

if [ -n "$record" ]; then
  docker run --rm --network none --user "$(id -u):$(id -g)" -v "$suite:/suite" -v "$work/out:/out:ro" -v "$adapter_file:/adapter:ro" "$python" \
    python -I -B /suite/compare.py /suite/expected /out "${identity[@]}" --record "$@"
else
  docker run --rm --network none -v "$suite:/suite:ro" -v "$work/out:/out:ro" -v "$adapter_file:/adapter:ro" "$python" \
    python -I -B /suite/compare.py /suite/expected /out "${identity[@]}" --differences /suite/differences.json "$@"
fi
