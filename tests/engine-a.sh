#!/usr/bin/env bash
# PRD 0093, Engine A first slice, piece 8d: the Engine A test harness and its smoke cases. Test code only.
#
#   bash tests/engine-a.sh             the harness's self-tests, the refusals before start, then the three Engine A
#                                      workloads on Compose with the hand-written fixture revision: the smoke cases,
#                                      the isolation of the test network and the hardening profile as the runtime reports it
#   bash tests/engine-a.sh --measure   also measures Postfix with each of its five capabilities removed (about 3 minutes)
#   bash tests/engine-a.sh --helm      also installs the chart on a local K3s node (tests/engine-a/helm.sh)
#   bash tests/engine-a.sh --keep      leaves the harness running and says how to stop it
#   ENGINE_A_REVISION=DIRECTORY        the revision to run instead of the fixture (the renderer's output)
#   ENGINE_A_ACCOUNTS=FILE             the mailboxes of that revision the smoke cases sign in to (address, credential,
#                                      organization), in the form of tests/engine-a/fixture/accounts.txt
#   ENGINE_A_EVIDENCE=DIRECTORY        where to keep the run's image record, results and measurements
#
# Everything runs in pinned containers on one internal Docker network (192.0.2.0/24, the documentation range) with no
# published port; the host needs only Docker with Compose and the containerd image store, and bash. Linux AMD64 only.
# Run one at a time: two runs cannot hold the same network. Everything a run creates in Docker is named
# mail-engine-a-test-* and removed at the end. tests/engine-a/README.md describes the harness.
set -euo pipefail
cd "$(dirname "$0")/.."
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
measure= helm= keep=
for argument in "$@"; do
  case $argument in
    --measure) measure=1 ;;
    --helm) helm=1 ;;
    --keep) keep=1 ;;
    *) echo "usage: bash tests/engine-a.sh [--measure] [--helm] [--keep]" >&2; exit 2 ;;
  esac
done
harness=tests/engine-a/harness.sh
accounts=$(realpath "${ENGINE_A_ACCOUNTS:-tests/engine-a/fixture/accounts.txt}")
work=$(mktemp -d)
id=mail-engine-a-test-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
export ENGINE_A_ID=$id ENGINE_A_STATE=$work/state
user="$(id -u):$(id -g)"
started=
cleanup() {
  code=$?
  if [ -n "$started" ] && [ "$code" != 0 ]; then bash "$harness" logs 30 2>&1 | grep -v 'no score registered' | tail -120 >&2 || true; fi
  if [ -n "$keep" ] && [ "$code" = 0 ]; then
    echo "KEPT the harness is still up. Stop it with: ENGINE_A_ID=$id ENGINE_A_STATE=$work/state bash $harness down && rm -rf $work"
    return
  fi
  ENGINE_A_OVERRIDE='' bash "$harness" down || true
  for refusal in "$work"/refusal-*; do
    [ -d "$refusal" ] && ENGINE_A_ID="$id$(basename "$refusal" | tr -d -)" ENGINE_A_STATE=$refusal ENGINE_A_OVERRIDE='' bash "$harness" down || true
  done
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL $*" >&2; exit 1; }
smoke() { # the smoke cases, or the ones named, in a client container on the test network
  docker run --rm --name "$id-client" --network "${id}_engine" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp:size=16m --env-file "$work/state/target.env" -v "$PWD/tests/engine-a:/harness:ro" -v "$accounts:/accounts.txt:ro" \
    -v "$work/state/peer:/peer" -v "$work/state/out:/out" "$python" python -I -B /harness/smoke.py "$@"
}

docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tests/engine-a/test_harness.py
echo "PASS harness self-tests: the test resolver answers only for its zones, the DKIM verifier refuses a changed message, and a revision outside the harness's limits is refused"

# Before anything runs: a definition or a revision that is not what the lock, the profile and the mounts allow is
# refused, and no workload, volume or network of the engine is left behind.
number=0
refused() { # what the refusal must say, then NAME=value settings for the harness
  local expected=$1 output rid; shift
  number=$((number + 1))
  rid="${id}refusal$number"
  mkdir -p "$work/refusal-$number"
  if output=$(env ENGINE_A_ID="$rid" ENGINE_A_STATE="$work/refusal-$number" ENGINE_A_REVISION=tests/engine-a/fixture/revision "$@" bash "$harness" up 2>&1); then
    echo "$output" >&2; fail "not refused: expected \"$expected\""
  fi
  grep -qF -- "$expected" <<<"$output" || { echo "$output" | tail -20 >&2; fail "refused for another reason than \"$expected\""; }
  [ -z "$(docker ps -aq --filter "name=^/$rid-(postfix|dovecot|rspamd)-1$")" ] || fail "a workload was created although the start was refused"
  [ -z "$(docker volume ls -q --filter "name=^${rid}_")" ] || fail "a volume was created although the start was refused"
  env ENGINE_A_ID="$rid" ENGINE_A_STATE="$work/refusal-$number" ENGINE_A_OVERRIDE='' bash "$harness" down
  rm -rf "$work/refusal-$number"
}
override() { # a second Compose file that changes one service
  printf '{"services": %s}\n' "$1" >"$work/override.yaml"
  echo "ENGINE_A_OVERRIDE=$work/override.yaml"
}
other=sha256:$(printf 'an image outside the lock' | sha256sum | cut -d' ' -f1)
refused "is not the one in the lock" "$(override "{\"dovecot\": {\"image\": \"docker.io/dovecot/dovecot@$other\"}}")"
refused "is referenced by tag or without a digest" "$(override '{"rspamd": {"image": "docker.io/rspamd/rspamd:4.3.4"}}')"
refused "is not in the lock" "$(override "{\"postfix\": {\"image\": \"mail-engine-a-test-elsewhere:5000/postfix@$other\"}}")"
refused "Compose service postfix: holds ports" "$(override '{"postfix": {"ports": ["2525:2525"]}}')"
refused "Compose service dovecot: adds the capabilities" "$(override '{"dovecot": {"cap_add": ["SYS_CHROOT"]}}')"
refused "Compose service dovecot: the mounts are not exactly the named volumes" "$(override '{"dovecot": {"volumes": ["/etc:/secrets:ro"]}}')"
mkdir -p "$work/revision"
cp -r tests/engine-a/fixture/revision/. "$work/revision/"
sed -i 's|/revision/secrets/tls/|/secrets/tls/|' "$work/revision/dovecot/dovecot.conf"
refused "The definitions of piece 8a mount no /secrets" "ENGINE_A_REVISION=$work/revision"
echo "PASS refused before any workload or volume of the engine existed: an image with another digest, an image by tag, an image from another repository, a published port, an added capability, a host path, and a revision that reads keys from a path no workload mounts (E-3, E-20, E-23)"

# The harness with the revision under test.
started=1
bash "$harness" up
echo "PASS the three Engine A workloads run from the generated Compose definition, after admission and the hardening check, with the Postfix image built from the pinned inputs, pushed to the registry inside the test network and recorded for this run"
smoke
left=$(bash "$harness" settle) || fail "the transport still holds $left messages"
[ "$(bash "$harness" queued outside.test)" = 0 ] || fail "a message for another domain is queued"
echo "PASS nothing is queued after the smoke cases, and nothing for a domain outside the engine (E-18, for the smoke cases only)"
bash "$harness" profile
bash "$harness" kill all
smoke receive-in-each-organization
bash "$harness" running >/dev/null
echo "PASS after SIGKILL of all three workloads they start again through the same checks, and mail is delivered"
if [ -n "$measure" ]; then
  bash tests/engine-a/measure.sh
  smoke receive-in-each-organization reply-reaches-the-peer-signed >/dev/null
fi
if [ -n "$helm" ]; then bash tests/engine-a/helm.sh; fi
bash "$harness" isolation

if [ -n "${ENGINE_A_EVIDENCE:-}" ]; then
  mkdir -p "$ENGINE_A_EVIDENCE"
  cp "$work/state/record.json" "$work/state/out/smoke.json" "$work/state/out/profile/profile.json" "$work/state/dns/queries.log" "$ENGINE_A_EVIDENCE/"
  [ -z "$measure" ] || cp "$work/state/out/measure/postfix.txt" "$ENGINE_A_EVIDENCE/postfix-capabilities.txt"
  [ ! -f "$work/state/out/helm.txt" ] || cp "$work/state/out/helm.txt" "$ENGINE_A_EVIDENCE/"
fi
echo "RECORD $(tr -d '\n' <"$work/state/record.json")"
echo "PASS the Engine A harness: 5 smoke cases on Compose with the fixture revision ${ENGINE_A_REVISION:+(replaced by $ENGINE_A_REVISION)}"
