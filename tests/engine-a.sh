#!/usr/bin/env bash
# PRD 0093, Engine A first slice, piece 8d: the Engine A test harness and its smoke cases. Test code only.
#
#   bash tests/engine-a.sh             the harness's self-tests, the refusals before start, then the three Engine A
#                                      workloads on Compose with the revision that Mail's renderer gives for the
#                                      two-organization settings fixture: the smoke cases, the filter's verdicts,
#                                      the filter taken away, the isolation of the test network and the hardening
#                                      profile as the runtime reports it
#   bash tests/engine-a.sh --measure   also measures Postfix with each of its five capabilities removed (about 3 minutes)
#   bash tests/engine-a.sh --helm      also installs the chart on a local K3s node: closed as shipped, then the same
#                                      smoke cases there, with test-only pods and policies (tests/engine-a/helm.sh)
#   bash tests/engine-a.sh --keep      leaves the harness running and says how to stop it
#   ENGINE_A_FIXTURE=NAME              the settings fixture to render (tests/engine/render-fixtures/NAME, which must
#                                      have an accounts.txt; default two-organizations)
#   ENGINE_A_REVISION=DIRECTORY        a revision directory to run instead of rendering one, as the renderer's writer
#                                      leaves it (with its file modes and revision.sha256)
#   ENGINE_A_ACCOUNTS=FILE             the mailboxes of that revision the smoke cases sign in to (address, credential,
#                                      organization)
#   ENGINE_A_EVIDENCE=DIRECTORY        where to keep the run's image record, results and measurements
#
# Everything runs in pinned containers on one internal Docker network (192.0.2.0/24, the documentation range) with no
# published port; the host needs only Docker with Compose and the containerd image store, and bash. Linux AMD64 only.
# The revision is not written by hand: the Dockerfile's test stage builds Mail's renderer, and a test entry point
# writes what it returns for the settings fixture (Dockerfile, stage engine-a-rendered). The renderer writes no file.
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
fixture=${ENGINE_A_FIXTURE:-two-organizations}
[[ $fixture =~ ^[a-z0-9-]+$ ]] && [ -f "tests/engine/render-fixtures/$fixture/settings.json" ] || { echo "FAIL no settings fixture named $fixture" >&2; exit 2; }
accounts=$(realpath "${ENGINE_A_ACCOUNTS:-tests/engine/render-fixtures/$fixture/accounts.txt}")
work=$(mktemp -d)
id=mail-engine-a-test-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
senders=$work/senders.txt
cat "$(dirname "$accounts")/senders.txt" >"$senders" 2>/dev/null || : >"$senders"
export ENGINE_A_ID=$id ENGINE_A_STATE=$work/state ENGINE_A_ACCOUNTS=$accounts ENGINE_A_SENDERS=$senders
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
  docker rm -f "$id-rendered" >/dev/null 2>&1 || true
  docker image rm "$id-rendered:test" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL $*" >&2; exit 1; }
smoke() { # the smoke cases, or the ones named, in a client container on the test network
  docker run --rm --name "$id-client" --network "${id}_engine" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp:size=16m --env-file "$work/state/target.env" -v "$PWD/tests/engine-a:/harness:ro" -v "$accounts:/accounts.txt:ro" -v "$senders:/senders.txt:ro" \
    -v "$work/state/peer:/peer" -v "$work/state/out:/out" "$python" python -I -B /harness/smoke.py "$@"
}

docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tests/engine-a/test_harness.py
echo "PASS harness self-tests: the test resolver answers only for its zones, the DKIM verifier refuses a changed message and takes what the signer signed, and a revision outside the harness's limits is refused"

# The revision under test: what Mail's renderer returns for the settings fixture, written by the test entry point
# with the modes the renderer gives (git keeps no 0640, so the checked-in expected tree is not what is staged; it
# must hold the same bytes).
if [ -n "${ENGINE_A_REVISION:-}" ]; then
  ENGINE_A_REVISION=$(realpath "$ENGINE_A_REVISION")
  echo "NOTE running the revision in $ENGINE_A_REVISION instead of rendering one"
else
  docker build -q --target engine-a-rendered --build-arg "FIXTURE=$fixture" -t "$id-rendered:test" . >"$work/render.txt" 2>&1 \
    || { tail -40 "$work/render.txt" >&2; fail "the renderer's test entry point did not write a revision for the fixture $fixture"; }
  docker create --name "$id-rendered" --network none "$id-rendered:test" >/dev/null
  mkdir "$work/rendered"
  docker cp -q "$id-rendered:/rendered/." "$work/rendered/"
  docker rm -f "$id-rendered" >/dev/null
  docker image rm "$id-rendered:test" >/dev/null 2>&1 || true
  ENGINE_A_REVISION=$work/rendered
  diff -r "$ENGINE_A_REVISION" "tests/engine/render-fixtures/$fixture/expected" >&2 \
    || fail "the revision the renderer wrote is not the expected tree of the fixture $fixture"
  echo "PASS the revision under test is what Mail's renderer returns for the settings fixture $fixture: revision $(cat "$ENGINE_A_REVISION/revision.sha256"), the bytes of the checked-in expected tree, with the file modes the renderer gives"
fi
export ENGINE_A_REVISION

# Before anything runs: a definition or a revision that is not what the lock, the profile and the mounts allow is
# refused, and no workload, volume or network of the engine is left behind.
number=0
refused() { # what the refusal must say, then NAME=value settings for the harness
  local expected=$1 output rid; shift
  number=$((number + 1))
  rid="${id}refusal$number"
  mkdir -p "$work/refusal-$number"
  if output=$(env ENGINE_A_ID="$rid" ENGINE_A_STATE="$work/refusal-$number" "$@" bash "$harness" up 2>&1); then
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
refused "Compose service dovecot: the mounts are not exactly the named volumes" "$(override '{"dovecot": {"volumes": ["/etc:/secrets/tls:ro"]}}')"
refused "Compose service rspamd: the mounts are not exactly the named volumes" "$(override '{"rspamd": {"volumes": ["rspamd-dkim:/secrets/dkim:rw"]}}')"
changed() { # a copy of the revision under test with one change, which the harness must refuse
  rm -rf "$work/revision"
  cp -a "$ENGINE_A_REVISION" "$work/revision"
}
changed; sed -i 's|/secrets/tls/|/revision/secrets/tls/|' "$work/revision/dovecot/dovecot.conf"
refused "reads a key from inside the revision volume" "ENGINE_A_REVISION=$work/revision"
changed; sed -i 's|/secrets/dkim/|/revision/current/rspamd/|' "$work/revision/rspamd/rspamd.conf"
refused "reads a key from inside the revision volume" "ENGINE_A_REVISION=$work/revision"
changed; printf -- '-----BEGIN PRIVATE KEY-----\nnot a key: a synthetic marker\n' >"$work/revision/rspamd/example-test-2026.key"
refused "the revision holds key material" "ENGINE_A_REVISION=$work/revision"
changed; sed -i 's|/secrets/tls/key.pem|/secrets/dkim/key.pem|' "$work/revision/postfix/main.cf"
refused "which is not in the operator secret this workload mounts" "ENGINE_A_REVISION=$work/revision"
rm -rf "$work/revision"
echo "PASS refused before any workload or volume of the engine existed: an image with another digest, an image by tag, an image from another repository, a published port, an added capability, a host path, an operator secret mounted for writing, and a revision that reads a key from inside the revision, that holds key material, or that reads another workload's secret (E-3, E-20, E-23)"

# The harness with the revision under test.
started=1
bash "$harness" up
echo "PASS the three Engine A workloads run from the generated Compose definition, after admission and the hardening check, with the Postfix image built from the pinned inputs, pushed to the registry inside the test network and recorded for this run"
smoke
# What the filter decided, from its own log: the cause of the filing, and that the signed message was checked and
# not merely unseen (owner decision 12; the score table is in PRD 0093, order step 8).
bash "$harness" verdict "$(cat "$work/state/out/subject-forged.txt")" R_SPF_FAIL DMARC_POLICY_REJECT | tee "$work/state/out/verdicts.txt" | grep -q ': add header, ' \
  || fail "the filter did not decide to mark the forged message"
bash "$harness" verdict "$(cat "$work/state/out/subject-signed.txt")" R_SPF_ALLOW R_DKIM_ALLOW DMARC_POLICY_ALLOW | tee -a "$work/state/out/verdicts.txt" | grep -q ': no action, score 0\.00 ' \
  || fail "the filter did not pass the signed message with a score of nothing"
cat "$work/state/out/verdicts.txt"
echo "PASS the filter's own log gives the cause: SPF fail and the DMARC reject policy for the forged message, which it marked; SPF, DKIM and DMARC passes for the peer's signed message, which it left alone"
left=$(bash "$harness" settle) || fail "the transport still holds $left messages"
[ "$(bash "$harness" queued outside.test)" = 0 ] || fail "a message for another domain is queued"
echo "PASS nothing is queued after the smoke cases, and nothing for a domain outside the engine (E-18, for the smoke cases only)"
bash "$harness" profile
# The filter taken away: the transport must fail closed, and work again when the filter is back.
bash "$harness" stop filter
smoke without-the-filter-mail-is-deferred
bash "$harness" start filter
smoke receive-in-each-organization >/dev/null
left=$(bash "$harness" settle) || fail "the transport still holds $left messages after the filter came back"
echo "PASS with the filter back, mail is delivered again and nothing is queued"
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
  cp "$work/state/record.json" "$work/state/out/smoke.json" "$work/state/out/verdicts.txt" "$work/state/out/profile/profile.json" "$work/state/dns/queries.log" "$ENGINE_A_EVIDENCE/"
  [ -z "$measure" ] || cp "$work/state/out/measure/postfix.txt" "$ENGINE_A_EVIDENCE/postfix-capabilities.txt"
  [ ! -f "$work/state/out/helm.txt" ] || cp "$work/state/out/helm.txt" "$work/state/out/smoke-k3s.json" "$work/state/out/verdicts-k3s.txt" "$ENGINE_A_EVIDENCE/"
fi
echo "RECORD $(tr -d '\n' <"$work/state/record.json")"
echo "PASS the Engine A harness: 9 smoke cases on Compose${helm:+ and the same 9 on K3s} with the revision $(cat "$ENGINE_A_REVISION/revision.sha256" 2>/dev/null || echo "in $ENGINE_A_REVISION")"
