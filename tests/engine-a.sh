#!/usr/bin/env bash
# PRD 0093, Engine A first slice, piece 8d: the Engine A test harness and its smoke cases. Test code only.
#
#   bash tests/engine-a.sh             the harness's self-tests, the refusals before start, then the three Engine A
#                                      workloads on Compose with the revision that Mail's renderer gives for the
#                                      two-organization settings fixture: the smoke cases, the filter's verdicts,
#                                      the filter taken away, the open-relay transcript (E-18), the reachability
#                                      test from outside the test network (E-20), the isolation of the test network
#                                      and the hardening profile as the runtime reports it
#   bash tests/engine-a.sh --measure   also measures Postfix with each of its five capabilities removed (about 3 minutes)
#   bash tests/engine-a.sh --helm      also installs the chart on a local K3s node: closed as shipped, then the same
#                                      smoke cases there, with test-only pods and policies, the hardening profile
#                                      against the pods, and revisions over the control link with each agent
#                                      stopped and killed in turn (tests/engine-a/helm.sh); then live cases of Mail's
#                                      own code in a test-only pod (tests/engine-a/helm-mail.sh; E-7, E-8, E-22)
#   bash tests/engine-a.sh --helm-only  the K3s leg without the cases on Compose: the rendering and the start of the harness, then
#                                      the chart on the K3s node, then the isolation check. With the first form in
#                                      another run it covers what --helm covers in one (CI: the jobs engine and engine-k3s)
#   bash tests/engine-a.sh --moves-only  the cases that move a domain between two installations and nothing else of the cases:
#                                      the start of the harness, a second installation beside it, and moves.sh
#                                      (E-25, E-30 to E-33). No other form runs them (CI: the job engine-moves)
#   bash tests/engine-a.sh --keep      leaves the harness running, also after a failure, and says how to stop it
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
measure= helm= keep= only= moves=
for argument in "$@"; do
  case $argument in
    --measure) measure=1 ;;
    --helm) helm=1 ;;
    --helm-only) helm=1 only=1 ;;
    --moves-only) moves=1 only=1 ;;
    --keep) keep=1 ;;
    *) echo "usage: bash tests/engine-a.sh [--measure] [--helm | --helm-only | --moves-only] [--keep]" >&2; exit 2 ;;
  esac
done
[ -z "$only" ] || [ -z "$measure" ] || { echo "FAIL --measure measures on Compose, whose cases --helm-only leaves out" >&2; exit 2; }
harness=tests/engine-a/harness.sh
# shellcheck source=tests/engine-a/kick.sh
. tests/engine-a/kick.sh
fixture=${ENGINE_A_FIXTURE:-two-organizations}
[[ $fixture =~ ^[a-z0-9-]+$ ]] && [ -f "tests/engine/render-fixtures/$fixture/settings.json" ] || { echo "FAIL no settings fixture named $fixture" >&2; exit 2; }
accounts=$(realpath "${ENGINE_A_ACCOUNTS:-tests/engine/render-fixtures/$fixture/accounts.txt}")
work=$(mktemp -d)
id=mail-engine-a-test-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
senders=$work/senders.txt
cat "$(dirname "$accounts")/senders.txt" >"$senders" 2>/dev/null || : >"$senders"
export ENGINE_A_ID=$id ENGINE_A_STATE=$work/state ENGINE_A_ACCOUNTS=$accounts ENGINE_A_SENDERS=$senders
user="$(id -u):$(id -g)"
started= flusher= requests=
cleanup() {
  code=$?
  [ -z "$flusher" ] || kill "$flusher" 2>/dev/null || true
  [ -z "$requests" ] || kill "$requests" 2>/dev/null || true
  if [ -n "$started" ] && [ "$code" != 0 ]; then bash "$harness" logs 30 2>&1 | grep -v 'no score registered' | tail -120 >&2 || true
    { echo "--- the transport's lines about messages it did not simply deliver, and about those a case missed (none when nothing follows)"
      docker logs "$id-postfix-1" 2>&1 | awk -v missing="$work/state/out/live/missing.txt" -f tests/engine-a/unsettled.awk | tail -200
      echo "--- the store's lines about the messages a case missed"
      docker logs "$id-dovecot-1" 2>&1 | awk -v missing="$work/state/out/live/missing.txt" -f tests/engine-a/unsettled.awk | tail -200
      for program in postfix dovecot rspamd; do echo "--- $program: its agent's last lines"; docker logs "$id-$program-1" 2>&1 | grep '^fp-mail-engine-agent' | tail -20; done
      echo "--- the store without its sign-ins and sessions"; docker logs "$id-dovecot-1" 2>&1 | grep -vE ' imap(-login)?[:(]| (Connect|Disconnect) from |^fp-mail-engine-agent' | tail -200; } >&2 || true
  fi
  if [ -n "$keep" ]; then
    echo "KEPT the harness is still up. Stop it with: ENGINE_A_ID=$id ENGINE_A_STATE=$work/state bash $harness down && rm -rf $work"
    return
  fi
  ENGINE_A_OVERRIDE='' bash "$harness" down || true
  for refusal in "$work"/refusal-*; do
    [ -d "$refusal" ] && ENGINE_A_ID="$id$(basename "$refusal" | tr -d -)" ENGINE_A_STATE=$refusal ENGINE_A_OVERRIDE='' bash "$harness" down || true
  done
  docker rm -f "$id-rendered" >/dev/null 2>&1 || true
  docker image rm --no-prune "$id-rendered:test" "$id-live:test" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL $*" >&2; exit 1; }
client() { # a file of tests/engine-a with its arguments, in a client container on the test network
  docker run --rm --name "$id-client${CLIENT_NAME:-}" --network "${id}_engine" ${CLIENT_IP:+--ip "$CLIENT_IP"} ${CLIENT_LIMIT:+-e "TARGET_AUTH_LIMIT=$CLIENT_LIMIT"} ${BEYOND:+-e "TARGET_BEYOND=$BEYOND"} --user "$user" --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp:size=16m --env-file "$work/state/target.env" -v "$PWD/tests/engine-a:/harness:ro" -v "$accounts:/accounts.txt:ro" -v "$senders:/senders.txt:ro" \
    -v "$ENGINE_A_REVISION/dovecot/users:/users.txt:ro" \
    -v "$work/state/peer:/peer" -v "$work/state/out:/out" "$python" python -I -B "/harness/$1" "${@:2}"
}
smoke() { client smoke.py "$@"; } # the smoke cases, or the ones named

# With --helm-only the cases on Compose are another run's (in CI the job engine; this run is the job engine-k3s): the
# self-tests, the refusals before start, the smoke cases, the lease cases and Mail's live cases are left out, and what
# the K3s leg stands on is kept: the rendering, the start of the harness with its admission and hardening checks, and
# the isolation check at the end. The lines left out stand between an "if" and its "fi" without indentation, so that
# the cases which other branches add there join without a conflict.
if [ -z "$only" ]; then
docker run --rm --network none -v "$PWD:/mail:ro" "$python" python -I -B /mail/tests/engine-a/test_harness.py
echo "PASS harness self-tests: the test resolver answers only for its zones, the DKIM verifier refuses a changed message and takes what the signer signed, and a revision outside the harness's limits is refused"
bash tests/engine-a/kick-test.sh
echo "PASS a request to the transport that ends because the queue manager closed the connection first (SIGPIPE), or because it has no socket yet, is made again, at most 20 times and printed; every other failure is a failure at once"
bash tests/engine-a/unsettled-test.sh
fi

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
  docker image rm --no-prune "$id-rendered:test" >/dev/null 2>&1 || true
  ENGINE_A_REVISION=$work/rendered
  diff -r "$ENGINE_A_REVISION" "tests/engine/render-fixtures/$fixture/expected" >&2 \
    || fail "the revision the renderer wrote is not the expected tree of the fixture $fixture"
  echo "PASS the revision under test is what Mail's renderer returns for the settings fixture $fixture: revision $(cat "$ENGINE_A_REVISION/revision.sha256"), the bytes of the checked-in expected tree, with the file modes the renderer gives"
fi
export ENGINE_A_REVISION

if [ -z "$only" ]; then   # the refusals before start, to the matching "fi" (not indented, see above)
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
fi   # the refusals before start

# E-20, before anything of the run exists: which mail ports another program of this machine already answers on at
# the host's own addresses. Nothing can be shown for those, and the reachability test says so (tests/engine-a/reach.sh).
bash tests/engine-a/reach.sh baseline

# The harness with the revision under test.
started=1
bash "$harness" up
echo "PASS the three Engine A workloads run from the generated Compose definition, after admission and the hardening check, with the Postfix image built from the pinned inputs, pushed to the registry inside the test network and recorded for this run"
if [ -z "$only" ]; then   # the cases on Compose, to the matching "fi" (not indented, see above)
smoke
beyond=$(bash tests/engine-a/beyond.sh start)
BEYOND=$beyond smoke a-listener-outside-is-not-reached
bash tests/engine-a/beyond.sh stop
# What the filter decided, from its own log: the cause of the filing, and that the signed message was checked and
# not merely unseen (owner decision 12; the score table is in PRD 0093, order step 8).
bash "$harness" verdict "$(cat "$work/state/out/subject-forged.txt")" R_SPF_FAIL DMARC_POLICY_REJECT | tee "$work/state/out/verdicts.txt" | grep -q ': add header, ' \
  || fail "the filter did not decide to mark the forged message"
bash "$harness" verdict "$(cat "$work/state/out/subject-signed.txt")" R_SPF_ALLOW R_DKIM_ALLOW DMARC_POLICY_ALLOW | tee -a "$work/state/out/verdicts.txt" | grep -q ': no action, score 0\.00 ' \
  || fail "the filter did not pass the signed message with a score of nothing"
bash "$harness" verdict "$(cat "$work/state/out/subject-unreachable.txt")" R_SPF_DNSFAIL ARC_DNSFAIL | tee -a "$work/state/out/verdicts.txt" | grep -q ': add header, ' \
  || fail "the filter did not decide to mark the message of a domain whose lookups fail"
grep -q '"name": "unreachable.test", "rcode": "SERVFAIL"' "$work/state/dns/queries.log" && grep -q '"name": "_dmarc.unreachable.test", "rcode": "SERVFAIL"' "$work/state/dns/queries.log" \
  || fail "the test resolver did not fail the SPF and DMARC lookups for unreachable.test"
cat "$work/state/out/verdicts.txt"
echo "PASS the filter's own log gives the cause: SPF fail and the DMARC reject policy for the forged message, which it marked; SPF, DKIM and DMARC passes for the peer's signed message, which it left alone; failed SPF and DMARC lookups, which the test resolver answered with a server failure, for the message of the unreachable domain, which it marked"
left=$(bash "$harness" settle) || fail "the transport still holds $left messages"
[ "$(bash "$harness" queued outside.test)" = 0 ] || fail "a message for another domain is queued"
echo "PASS nothing is queued after the smoke cases, and nothing for a domain outside the engine (E-18, for the smoke cases only)"
bash "$harness" profile
# The filter taken away: the transport must fail closed, and work again when the filter is back.
# It is taken in the middle of a message that a second client is sending; that case (E-12) asks for the stop and for
# the start, and the case without a filter runs between the two.
rm -f "$work/state/out"/ask-filter-* "$work/state/out"/done-filter-*
CLIENT_NAME=-inside smoke the-filter-lost-inside-a-message-defers-it &
inside=$!
asks() { # what the case beside this asks for; a case that ended without asking has failed
  while [ ! -e "$work/state/out/ask-$1" ]; do
    kill -0 "$inside" 2>/dev/null || fail "the case of the filter lost inside a message ended before it asked for $1"
    sleep 0.1
  done
}
asks filter-stop
bash "$harness" stop filter
: >"$work/state/out/done-filter-stop"
asks filter-start   # after what the case holds without the filter, so that one record is written at a time
smoke without-the-filter-mail-is-deferred
bash "$harness" start filter
: >"$work/state/out/done-filter-start"
wait "$inside" || fail "the case of the filter lost inside a message failed"
smoke receive-in-each-organization >/dev/null
left=$(bash "$harness" settle) || fail "the transport still holds $left messages after the filter came back"
echo "PASS with the filter back, mail is delivered again and nothing is queued"
# The resolver taken away (review of the renderer, second pass, 2026-12-26; written and NOT yet run when it was added):
# ordinary mail must be deferred, not filed in Junk, and be delivered to the inbox again when the resolver is back.
bash "$harness" stop resolver
smoke without-the-resolver-mail-is-deferred
bash "$harness" start resolver
smoke receive-in-each-organization signed-peer-mail-reaches-the-inbox >/dev/null
left=$(bash "$harness" settle) || fail "the transport still holds $left messages after the resolver came back"
echo "PASS without the resolver ordinary mail is deferred with a temporary error and filed nowhere; with it back, mail is delivered to the inbox again"
# E-18: the open-relay transcript (tests/engine-a/relay.py). Every attempt must be refused by the engine with a
# permanent error; then the transport itself is asked that it never handed a message for one of the transcript's
# recipients to a delivery agent and that nothing is queued. It runs here, after the cases that sign in and before
# the workloads are killed, because the store answers sign-ins from an address later after a failed one (relay.py).
# Written on 2026-12-26 and NOT run in the harness when it was added.
client relay.py | tee "$work/state/out/relay.txt"
bash "$harness" relayed open-relay-victim
left=$(bash "$harness" settle) || fail "the transport still holds $left messages after the open-relay transcript"
[ "$(bash "$harness" queued outside.test)" = 0 ] || fail "a message for another domain is queued after the open-relay transcript"
echo "PASS the open-relay transcript on Compose: $(grep -c '^REFUSED' "$work/state/out/relay.txt") attempts, each refused with a permanent error and its reply recorded, and the queue is empty afterwards (E-18)"
# E-24: the transcripts that a native part will be held to (tests/engine/conformance), against Engine A, whose behaviour
# is the expected one. Asked twice, and the second time stands for the second target here: each status must be the one
# recorded, and the repetition must give the same. One guess at a sign-in is among them, which the programs count by
# address, so each run has an address that no other client of the harness gets.
for name in engine-a engine-a-again; do
  [ $name = engine-a ] && address=192.0.2.60 || address=192.0.2.61
  docker run --rm --name "$id-conformance" --network "${id}_engine" --ip "$address" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
    -v "$PWD/tests/engine/conformance:/conformance:ro" -v "$work/state/target.env:/target.env:ro" -v "$accounts:/accounts.txt:ro" -v "$work/state/out:/out" "$python" \
    python -I -B /conformance/conformance.py run /conformance/transcripts.json /target.env /accounts.txt "$name" "/out/conformance-$name.json"
done
docker run --rm --network none --user "$user" -v "$PWD:/mail:ro" -v "$work/state/out:/out:ro" "$python" sh -c 'exec python -I -B /mail/tests/engine/conformance/conformance.py judge \
  /mail/tests/engine/conformance/transcripts.json /mail/tests/engine/conformance/differences.json /mail/prds/*/0093-mail-hosting-engines.md /out/conformance-engine-a.json /out/conformance-engine-a-again.json' \
  || fail "Engine A does not behave as the conformance transcripts record"
echo "PASS Engine A gives every status the conformance transcripts record, and the same again when it is asked again (E-24)"
# Piece 8c-18 (E-21, E-15): what refused sign-ins cost the next sign-in from the same address (tests/engine-a/signin.py):
# the store slows a guesser, a member of the other organization behind the same address is slowed with it and never
# refused, and that ends with one sign-in that is taken. About two minutes. On Compose only: it is the behaviour of
# the two programs, the same in both legs. Written on 2026-12-26 and NOT run in the harness when it was added.
client signin.py | tee "$work/state/out/signin.txt"
# Piece 8c-18, the transport's count of sign-ins by client address (tests/engine-a/budget.py): from the address the
# revision names for Mail's own client two more sign-ins than the limit are taken within a minute; from the smoke
# client's address the limit exceeded by one is answered 450. The client that stands for Mail has Mail's address,
# which no container holds here (the live cases, which use it, come later). About two and a half minutes, most of it
# waiting for the transport's minute. Written on 2026-12-27 and NOT run in the harness when it was added.
exempt=$(sed -n 's/^smtpd_client_event_limit_exceptions = //p' "$ENGINE_A_REVISION/postfix/main.cf")
limit=$(sed -n 's/^smtpd_client_auth_rate_limit = //p' "$ENGINE_A_REVISION/postfix/main.cf")
[ -n "$limit" ] || fail "the revision renders no limit of sign-ins by client address"
if [ -n "$exempt" ]; then
  CLIENT_IP=$exempt CLIENT_LIMIT=$limit client budget.py exempt | tee "$work/state/out/budget-exempt.txt"
else
  echo "NOTE the revision names no address for Mail's own client, so no address is outside the transport's limits and that case is not run"
fi
CLIENT_LIMIT=$limit client budget.py counted | tee "$work/state/out/budget-counted.txt"
bash "$harness" kill all
smoke receive-in-each-organization
bash "$harness" running >/dev/null
echo "PASS after SIGKILL of all three workloads they start again through the same checks, and mail is delivered"
if [ -n "$measure" ]; then
  bash tests/engine-a/measure.sh
  smoke receive-in-each-organization reply-reaches-the-peer-signed >/dev/null
fi
# E-29 without Mail: every program runs under a lease, which the harness's keeper renews in the place of Mail.
bash tests/engine-a/lease.sh
smoke receive-in-each-organization >/dev/null
left=$(bash "$harness" settle) || fail "the transport still holds $left messages after the lease cases"

# Piece 8c: Mail's own adapter drives the engine through the agents. From here on the revision in force is one Mail
# rendered and the agents staged; the revision the harness restored at the start (revision 0) is replaced.
bash "$harness" control
docker build -q --target engine-a-live -t "$id-live:test" . >"$work/live.txt" 2>&1 || { tail -40 "$work/live.txt" >&2; fail "Mail's test binary could not be built"; }
export ENGINE_A_MAIL_IMAGE=$id-live:test
partial=a_newly_blocked_sender_is_not_let_through_later_than_the_bound_when_the_rollout_stops_after_one_or_two_programs
second_copy() { # second-copy.py's word on why that case found a message in both folders; the case has failed either way
  local logs=$work/state/out/second-copy program
  mkdir -p "$logs"
  for program in dovecot postfix; do docker logs --timestamps "$id-$program-1" >"$logs/$program.log" 2>&1 || true; done
  touch "$work/state/out/cuts.txt"
  docker run --rm --network none --user "$user" -v "$PWD/tests/engine-a:/harness:ro" -v "$work/state/out:/out:ro" "$python" python -I -B /harness/second-copy.py \
    /out/second-copy/dovecot.log /out/second-copy/postfix.log /out/cuts.txt "/out/live-$partial.txt" "$1" || true
}
live() { # one live case of src/engine/a/live.rs, then NAME=value settings for it
  local began
  began=$(date +%s.%N)
  bash "$harness" mail "engine::a::live::$1" "${@:2}" >"$work/state/out/live-$1.txt" 2>&1 \
    || { tail -60 "$work/state/out/live-$1.txt" >&2; [ "$1" != "$partial" ] || second_copy "$began" >&2; fail "the live case $1 failed"; }
  grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$work/state/out/live-$1.txt" || { tail -20 "$work/state/out/live-$1.txt" >&2; fail "the live case $1 did not run"; }
  # A case that passed although a change was first answered "pending": which program it was, for whoever reads the run.
  if grep -q 'the change after the restore was answered' "$work/state/out/live-$1.txt"; then grep -E 'engine a: |the change after the restore was answered' "$work/state/out/live-$1.txt" >&2; fi
}
value() { # value FILE KEY...: one value of a live case's result
  docker run --rm --network none --user "$user" -v "$work/state/out/live:/live:ro" "$python" python -I -c '
import json, sys
found = json.load(open("/live/" + sys.argv[1] + ".json"))
for key in sys.argv[2:]: found = found[int(key)] if isinstance(found, list) else found[key]
print(found if not isinstance(found, (list, dict)) else json.dumps(found))' "$@"
}
# What a live case can not do itself it asks of the harness by leaving a file: kill-PART (SIGKILL of a workload, the
# agent and its program together, and its start), kill-staging-PART (the same, when its volume holds a revision that is not
# staged yet), partition-PART and heal-PART (PART, or mail, leaves the test network
# and joins it again), hang-PART and unhang-PART (the agent of PART is stopped where it stands, and goes on), replace-revisions-PART (the workload is ended and started again with an empty revision volume),
# put-off (waits until the transport has tried everything it holds), show-queue (what the transport holds, as it says it, in queue.jsonl), flush-transport (the transport tries again at once what it holds), returned-ADDRESS (the transport is asked to try
# again until its log says that a message it took for ADDRESS was returned because the store refused the mailbox's
# identifier; a failure after two minutes). This loop does it, writes down when it had done it, and takes the file away.
mkdir -p "$work/state/out/live"
. tests/engine-a/put-off.sh
(
  while :; do
    for request in "$work/state/out/live"/kill-* "$work/state/out/live"/partition-* "$work/state/out/live"/heal-* "$work/state/out/live"/hang-* "$work/state/out/live"/unhang-* "$work/state/out/live"/replace-revisions-* "$work/state/out/live"/backup-* "$work/state/out/live"/flush-* "$work/state/out/live"/returned-* "$work/state/out/live"/peer-* "$work/state/out/live"/put-off "$work/state/out/live"/show-queue; do
      [ -e "$request" ] || continue
      name=$(basename "$request")
      case $name in
        kill-staging-*) bash "$harness" kill-staging "${name#kill-staging-}" ;;
        kill-*) bash "$harness" kill "${name#kill-}" agents ;;
        partition-*) bash "$harness" partition "${name#partition-}" ;;
        heal-*) bash "$harness" heal "${name#heal-}" ;;
        hang-* | unhang-*) bash "$harness" "${name%%-*}" "${name#*-}" ;;
        # The synthetic peer takes the recipients it put off until now (peer-accepts-later).
        peer-accepts-later) touch "$work/state/peer/accepts-later" ;;
        put-off) put_off docker exec "$id-postfix-1" postqueue -c /revision/current/postfix -j ;;
        show-queue) docker exec "$id-postfix-1" postqueue -c /revision/current/postfix -j >"$work/state/out/live/queue.jsonl" || { rm -f "$work/state/out/live/queue.jsonl"; false; } ;;
        backup-all) bash "$harness" backup ;;
        replace-revisions-*) bash "$harness" replace-revisions "${name#replace-revisions-}" ;;
        # The transport tries again at once what it holds (flush-transport).
        # The rendered transport has no pickup service, which postqueue -f also wakes, so the queue manager is woken itself.
        flush-*) kicked docker exec "$id-postfix-1" postkick -c /revision/current/postfix public qmgr DFA ;;
        returned-*)
          returned=1
          for _ in $(seq 40); do
            docker exec "$id-postfix-1" postkick -c /revision/current/postfix public qmgr DFA || true
            sleep 3
            if docker logs "$id-postfix-1" 2>&1 | grep -F "orig_to=<${name#returned-}>" | grep -F '@mailbox.invalid>' | grep 'status=bounced (host .* said: 550 5\.1\.1 ' >/dev/null; then returned=0; break; fi
          done
          [ "$returned" = 0 ] ;;
      esac >>"$work/state/out/live-requests.txt" 2>&1 || echo "FAIL $name" >>"$work/state/out/live-requests.txt"
      date +%s.%N >"$work/state/out/live/done-$name"
      rm -f "$request"
    done
    sleep 0.05
  done
) &
requests=$!
(for _ in $(seq 50); do kicked docker exec "$id-postfix-1" postkick -c /revision/current/postfix public qmgr DFA 9>/dev/null || fail "the running transport did not take a request"; done) >"$work/kicked.txt" 2>&1 \
  || { cat "$work/kicked.txt" >&2; exit 1; }
! grep -q '^KICKED AGAIN after exit code 1 ' "$work/kicked.txt" || { cat "$work/kicked.txt" >&2; fail "the running transport had no socket for a request"; }
echo "PASS the running transport took 50 of 50 requests to try its queue again; $(grep -c '^KICKED AGAIN after exit code 141' "$work/kicked.txt" || true) times the queue manager had closed the connection before postkick was done, and the request was made again"
live mail_enables_a_domain_and_the_mailbox_receives_and_is_read
echo "PASS Mail's own code path with a real PostgreSQL: the hosting layer and the Engine A adapter added and verified a domain, created a mailbox and issued a credential; each change was rendered, staged and switched by the three agents and recorded as active only then (revision $(value mail-path activeRevision), hash $(value mail-path hash)); mail handed to the transport was read over IMAP with that credential, in $(value mail-path folder); a second start of Mail found the engine running what the tables say (first-slice step 1; E-2, E-7)"
# E-15 through Mail's own code and the running programs (written 2026-12-26 and NOT yet run when it was added).
live two_organizations_on_engine_a_can_not_reach_each_other_through_mail_or_the_programs
echo "PASS two organizations that Mail made on the one engine can not reach each other (E-15): the second's administrator was refused $(value isolation refusedThroughMail) operations of the hosting layer on the first's domain, mailbox, credential and deliveries, and $(value isolation refusedThroughTheEngineInterface) of the engine interface with its own proof; afterwards every program ran the revision of before and Mail held no new revision for either; the store took neither credential for the other's mailbox; two sessions with a recipient in each were filed by each recipient's lists only ($(value isolation filedByTheRecipientsListsOnly)); a mailbox the first disabled took nothing from the second"
live a_revision_the_checker_refuses_is_not_switched
echo "PASS a revision that a program's own checker refuses is staged and switched nowhere: for each of $(value refused-revision refused | grep -o '"program"' | grep -c .) programs in turn the agent answered check-refused, Mail's protocol reported the revision refused, and all three agents reported exactly what they reported before; a revision under another hash, a path outside the revision, key material, a switch to what is not staged and a discard of what is in force are refused as well (E-7)"
echo "PASS a revision that every program would take, with a setting outside the rendering allow-list, was refused by Mail itself before any agent was asked, and nothing of it was staged (E-4): $(value unlisted)"
live revocation_ends_an_open_session_within_the_bound
echo "PASS revoking a credential, and disabling a mailbox, ended four open IMAP sessions (one in IDLE, one that only had a folder open, one that was fetching the whole mailbox without a pause and one in the middle of appending) within 5 seconds of the request, and no sign-in that began later than that was taken (the sessions and a sign-in every 200 ms were watched beside the request, from the moment it was asked; confirmedMs is when Mail had the engine's confirmation, which E-16 does not hold to the 5 seconds): $(value revocation); the confirmation Mail recorded is what the store's agent reported afterwards (E-16, E-8)"
live a_stalled_receive_and_submit_do_not_delay_a_revocation
echo "PASS with a receive and a submit of the adapter stalled in sessions with a transport that never answers, a revocation still ended the open session within 5 seconds of the request, no sign-in that began later than that was taken, and the engine confirmed it (the sessions and a sign-in every 200 ms were watched beside the request, from the moment it was asked; confirmedMs is when Mail had the engine's confirmation, which E-16 does not hold to the 5 seconds): $(value stalled) (the adapter holds no lock a revocation needs while it talks to the transport)"
# Finding C, the rest: a revocation takes its turn from a change that holds the adapter.
live a_revocation_takes_its_turn_from_a_change_that_is_being_staged
echo "PASS a revocation that arrived while another change held the adapter, 12 seconds from being staged, was not answered as unconfirmed because of it: the change gave way and was deferred, the open session was over within 5 seconds of the request and no sign-in that began later than that was taken, the engine confirmed the revocation, and the change was made when it was asked again (the sessions and a sign-in every 200 ms were watched beside the request, from the moment it was asked; confirmedMs is when Mail had the engine's confirmation, which E-16 does not hold to the 5 seconds): $(value turn) (E-16; review of PR 46, finding C)"
# E-29, E-16 with Mail cut off the test network, and E-28 with one workload cut off in the middle of a rollout. A
# probe beside the engine asks for work the whole time (tests/engine-a/probe.py).
bash "$harness" probe start partition probe-account-partition.json
live an_engine_that_can_not_hear_mail_takes_no_work_and_comes_back_with_the_revision_in_force
bash "$harness" probe stop partition
echo "PASS with Mail's container cut off the test network, so that no agent heard Mail: within 5 seconds of the cut the store took no sign-in, the open session was over and the transport greeted nobody; each program was stopped once; a credential revoked during the cut was owed, and with the network back Mail renewed nothing and no program ran, for longer than a lease, and a renewal of another revision started none; the engine came back only when the revocation was asked again and the revision without the credential was in force, and from 5 seconds after the cut to the end the probe's sign-ins with the revoked credential were never taken: $(value partition) (E-29, E-16)"
bash "$harness" probe start partial probe-account-partial.json
live a_rollout_that_reaches_only_some_programs_defers_the_whole_server_until_it_is_complete
bash "$harness" probe stop partial
echo "PASS a rollout that reached one program (the filter cut off the test network) and one that reached two (the transport cut off): Mail reported the revision as pending and renewed nothing, deferred the mail it was handed, and within 5 seconds of the first program's switch no program took work; with the workload back Mail put the revision in force everywhere by itself, and every deferred message was delivered: $(value partial) (E-28, E-8: deferral for the whole server, the restrictive reading)"
# E-8 and E-28, a setting probed every 200 ms: the blocked senders of each level, in an undisturbed rollout (48 seconds
# in the hosted run of 72d052c) and with the rollout stopped after the first program for two levels and after the
# second for the third (three rollouts, about 100 seconds each in that run, in which the third failed). The second case stops every program by the lease while
# the transport may hold mail it took a moment before, so the queue is flushed while it runs.
live the_match_table_of_blocked_senders_gives_the_same_answers_on_a_hosted_mailbox
echo "PASS the match table of blocked senders gives on a hosted mailbox the answers Mail gives on an external one, but for the differences the table names, and a message with two From addresses is filed when either is blocked; the From headers that are no address are judged by the pinned store alone (tests/engine-render.sh): $(value match-table) (E-13; 0067 B-1 and B-2)"
live a_newly_blocked_sender_is_not_let_through_later_than_the_bound_after_an_undisturbed_change
echo "PASS a sender newly blocked at the server's, an organization's and a member's level, and a sender whose mail became spam when the sensitivity went from low to medium, with mail of that sender handed to the transport every 200 ms from before the change until 10 seconds after it: no message taken later than 5 seconds after the request is in the inbox, none is in both folders or in none, and between 5 and 10 seconds the sender's mail was filed in Junk by a store that ran (E-8, Compose, an undisturbed rollout; whether a program was stopped meanwhile is in the result and is not what passes): $(value e8-undisturbed)"
( while sleep 2; do docker exec "$id-postfix-1" postkick -c /revision/current/postfix public qmgr DFA >/dev/null 2>&1 || true; done ) &
flusher=$!
live "$partial"
kill "$flusher" 2>/dev/null || true
wait "$flusher" 2>/dev/null || true
flusher=
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS the same probe with the rollout stopped after the first program (the filter cut off the test network) and after the second (the transport cut off), for each level: no message taken later than 5 seconds after the request is in the inbox, none is in both folders or in none, Mail deferred what it was handed and as many messages were delivered afterwards, and once the revision was in force everywhere the sender's mail was filed in Junk (E-8, E-28, Compose). For how long each program was stopped by its lease and what the probe got meanwhile is in the result; that outage is the deferral and is not counted as the setting at work: $(value e8-partial)"
# E-7: the live case asks for an agent to be killed by leaving a file (kill-PART, above).
live an_agent_killed_between_the_steps_of_a_switch_leaves_whole_revisions_and_mail_converges
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS each of the three agents was killed with SIGKILL after a stage, after the first program switched and after all switched (9 kills): every workload came back holding one whole revision, the one before or the new one, said which, and ran no program without a lease; Mail put the new revision in force everywhere by pushing it again: $(value killed)"
live an_agent_killed_while_it_stages_a_revision_leaves_the_one_before_in_force_and_mail_converges
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS each of the three agents was killed with SIGKILL while it staged a revision with the three lists of blocked senders full, at a moment in which its volume held the unfinished directory of it: the staging was never answered, every program held the revision before, whole, and none held the one that was cut off; Mail staged it again and had it in force everywhere: $(value killed-staging) (E-7)"
live a_switch_in_which_an_agent_is_held_up_for_longer_than_a_lease_ends_in_force
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS the filter's agent stood still (SIGSTOP) in the middle of a switch until the lease of the store, which had switched first, was over: the change was in force when the agent went on, because Mail asked the programs once more: $(value held-up) (E-7, E-29)"
contract_fails=${ENGINE_A_CONTRACT_FAILS-$(sed '/^#/d' tests/engine-a/contract-fails.txt | paste -sd'|')}
live the_contract_fixtures_run_against_engine_a "FP_ENGINE_A_CONTRACT_FAILS=$contract_fails"
echo "CONTRACT $(value contract steps) steps; passed: $(value contract passed); refused as unsupported: $(value contract refusedAsUnsupported); not arranged by this bench: $(value contract notArranged); held instead of refused as too large: $(value contract held); refusals given where expected: $(value contract refusals); failed: $(value contract failed)"
echo "PASS the contract fixtures of interface $(value contract interface) ran to their end against Engine A through a witness that reads mailboxes over IMAP and the synthetic peer's received mail: $(value contract passed | grep -o '",' | grep -c . | awk '{print $1+1}') scenarios passed, 2 were refused as unsupported (aliases, quotas), 1 was not arranged and is not shown here (the withdrawal of access that is owed), the two largest lists were refused as too large, the change that the store's checker refused as invalid, the calls made while Mail was cut off the test network as unavailable and the new changes of a full ledger as deferred, and the scenarios that failed are exactly those listed in tests/engine-a/contract-fails.txt: $(value contract failed) (E-2)"
# E-2, the second sentence: the walk through every answer of Mail's hosting layer that the service suite makes with the
# test double, unchanged, with Engine A.
live mails_answers_have_for_engine_a_the_shape_they_have_for_the_test_double
echo "PASS Mail's hosting layer answered Engine A as it answers the test double: $(value shape answers) answers in the order and with the refusals of src/hosting/walk.json, each in the shape src/hosting/answers.json declares, and nothing but the status's engine ($(value shape status engine)) names the engine or one of its programs (E-2: the layer only; there is no route, screen or settings declaration for hosting to compare)"
live a_switch_reloads_only_the_program_whose_part_changed
echo "PASS a switch makes a program read its configuration again only when its own part of the revision changed: $(value reloads) (the same bytes under a new number reload nothing; another sensitivity reloads the filter alone; all three report the new number and hash each time)"
# The transport retries what a part did not take while it reloaded; the queue is flushed while the burst runs.
( while sleep 2; do docker exec "$id-postfix-1" postkick -c /revision/current/postfix public qmgr DFA >/dev/null 2>&1 || true; done ) &
flusher=$!
live a_switch_during_a_delivery_burst_loses_no_acknowledged_mail
echo "PASS revisions that change the filter's part were switched while mail kept arriving: $(value burst) (the store was not made to read its configuration again; no acknowledged message is missing and none is in the mailbox twice; lapses: no program was stopped for its lease while Mail renewed, E-29)"
live a_mailbox_added_during_a_delivery_burst_loses_no_acknowledged_mail
echo "PASS mailboxes were added while mail kept arriving: $(value burst-store) (a new mailbox changes only files the store reads at each use, so the store was not made to read its configuration again; no acknowledged message is missing and none is in the mailbox twice)"
# Review of pull request 50, item 3: revisions that really change the store's part under load, and the store's
# workload killed while one is put in force (kill-store, above). Four bursts, counted apart.
live store_revisions_switched_under_load_lose_nothing_and_deliver_nothing_twice
echo "PASS the store's part changed under load: files it reads at each use, $(value store-stress files revisions) revisions, $(value store-stress files acknowledged) acknowledged messages, $(value store-stress files missing) missing, $(value store-stress files deliveredTwice) in the mailbox twice, and the store was made to read its configuration $(value store-stress files reloads store) times (none missing, none twice and no reload are required)"
echo "PASS the limit on a member's sessions, in the store's own configuration file, changed under load $(value store-stress configuration revisions) times: the agent ended the store's process that hands the settings to each new process and told no running process to stop, $(value store-stress configuration acknowledged) acknowledged messages, $(value store-stress configuration missing) missing, $(value store-stress configuration deliveredTwice) in the mailbox twice (none missing and none twice are required); with 2, 1 and 3 sessions allowed, of three sign-ins $(value store-stress sessionsTakenOfThreeWithTwoOneAndThreeAllowed) were taken"
echo "PASS the delay after a failed sign-in, in the same file, changed under load, so the store was made to read its configuration $(value store-stress reload reloads store) times: $(value store-stress reload acknowledged) acknowledged messages, $(value store-stress reload missing) missing (none is required), deliveredTwice $(value store-stress reload deliveredTwice) (counted and reported, NOT refused: a store that reloads ends its deliveries, and one that had stored its message is delivered again; PRD 0093, order step 8, has the owner question)"
echo "PASS the store's workload was killed $(value store-stress kill kills) times while a revision that changes its configuration was put in force under load: Mail pushed the revision again $(value store-stress kill pushedAgain) times until it was in force, $(value store-stress kill acknowledged) acknowledged messages, $(value store-stress kill missing) missing (none is required), deliveredTwice $(value store-stress kill deliveredTwice) (counted and reported, NOT refused)"
echo "PASS mailboxes were taken away again under load, $(value store-stress withdrawals revisions) revisions: the agent ended the store's process that answers sign-ins and lookups instead of waiting for the clock, $(value store-stress withdrawals acknowledged) acknowledged messages, $(value store-stress withdrawals missing) missing, $(value store-stress withdrawals deliveredTwice) in the mailbox twice, and the store was made to read its configuration $(value store-stress withdrawals reloads store) times (none missing, none twice and no reload are required)"
kill "$flusher" 2>/dev/null || true
wait "$flusher" 2>/dev/null || true
flusher=
# E-14: 500 deliveries to one mailbox with the three lists of blocked senders full, and with none for comparison.
live five_hundred_deliveries_with_the_three_lists_full_stay_within_the_budget
echo "PASS with 10,000 blocked senders of the server, 10,000 of the organization and 1,000 of the member, 500 messages to one mailbox were all in its inbox once, within the provisional budget, and the last entry of each list filed its sender in Junk: $(value lists) (E-14)"
# The review of pull request 50: the adapter's ledger at its bound (four operations here).
live a_full_ledger_defers_a_new_change_takes_a_revocation_and_has_room_once_mails_tables_settle_one
echo "PASS with the adapter's ledger full of operations that Mail's tables do not hold as settled, a new change was refused as deferred and neither the model nor the revision in force changed; a revocation was applied, confirmed and kept beyond the bound, with nothing owed; and once the reconciler had Mail's tables hold the operations as in force again, and all but the oldest stayed so, the deferred change was put in force and no unsettled operation had been forgotten: $(value room)"
# The review of pull requests 47 and 50: an organization's intents against the real engine. Mail stopped at each step
# of a change and a new adapter over the same database; an agent killed between the engine applying and Mail
# recording (kill-store, above); a rollout cut off after the first program (partition-filter, heal-filter).
live an_organizations_intent_is_replayed_once_after_mail_stopped_at_each_step_and_an_engines_refusal_is_taken_back
echo "PASS an organization's intent against the real engine: a change the engine refused was taken back in Mail and made no revision; Mail stopped before the intent's commit left nothing; stopped after it, a new adapter rendered the change from Mail's tables and the replay was answered with that revision; stopped after the engine applied it, a new adapter made no revision and the replay was answered with the one in force; and after Mail's commit of the answer failed the same adapter answered a repetition. Each time Mail's record and the three agents' reports named the same number and hash: $(value intent-replay)"
live an_agent_killed_after_the_engine_applied_a_change_and_before_mail_recorded_it_costs_no_second_application
live an_organizations_change_cut_off_in_the_middle_of_its_rollout_is_pending_in_mail_and_in_force_once
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS the store's workload was killed after the engine applied an organization's change and before Mail recorded it: the replay was answered as a repetition, Mail recorded the change as in force only when all three programs ran the revision again, and that was the revision the engine had applied, number and hash: $(value intent-killed)"
echo "PASS an organization's change whose rollout was cut off after the first program (the filter off the test network) was acknowledged and pending in Mail with the generation the engine named, never active while the filter was away, and in force afterwards as that same revision, put there by Mail itself and recorded by the reconciler: $(value intent-cut)"
live the_servers_values_are_replayed_after_a_restart_and_after_a_lost_answer
echo "PASS the server's own values go through a durable intent against Engine A: $(value server-intent) (restart: Mail stopped after it committed a change of the sensitivity and before it asked; a new adapter read Mail's tables and the reconciler settled the intent at the revision the engine then ran. lostAnswer: the engine took a change of the server's list and Mail did not learn the answer; asked again for the same operation the adapter made no second revision. lostAnswerThenRestart: the same with a new adapter in between. Each revision of the server is recorded as active with the engine's number and hash for it)"
live a_change_of_the_server_that_engine_a_refuses_is_taken_back
echo "PASS a change of the server that Engine A refuses is taken back: $(value server-refusal) (Mail stopped after it committed a change of the sensitivity; the adapter held the intent's identifier for other content and refused the change as a conflict when the reconciler asked; Mail's tables then held the value before, the revision as refused and the intent as closed; the engine ran the revision it ran before, also after a restart of the adapter; and the same value, asked for again, was put in force)"
live a_change_that_a_programs_checker_refuses_is_taken_back_and_holds_nothing_back
echo "PASS a change that a program's own checker refuses is taken back and holds nothing back: $(value checker-refusal) (the adapter replaced one line of each revision it rendered with a value the store's checker refuses; a change of the server's sensitivity and a change of an organization's blocked senders were each refused as invalid, Mail's tables held the values before with the intents closed and the revisions refused, the agents held nothing of a refused revision and ran what they ran; then the same two changes were put in force)"
# E-11, first step (8c-9): Mail's own mail client against a hosted mailbox, through the operator's approved destinations.
live mails_own_client_reads_changes_and_sends_through_a_hosted_mailbox_and_loses_nothing_while_the_engine_is_stopped
echo "PASS Mail's own client code (the approved destinations, the connections, the synchronization, delivery and Sent-copy workers) used a hosted mailbox as it uses a provider's: $(value client rules) (what each set of approved destinations got); it synchronized what the peer delivered, read a message, set and took off flags, moved one to a folder it created and deleted one; a message through the submission listener reached the peer once, signed for the hosted domain, with one copy in Sent. With every program stopped after Mail renewed nothing: $(value client stopped); afterwards: $(value client back) (E-11, first step: the account path and the service suite are not built)"
echo "PASS the account of the hosted mailbox came by the product's path, not by a row the test wrote: $(value client account); and with the mailbox disabled it stopped with the reason, opened no connection and sent nothing, and went on when the mailbox was restored: $(value client disabled)"
# The review of pull request 56, piece 8c-20 (written 2026-12-26 and NOT run when they were added: their first run is
# the hosted one). A revocation against a slow settings update, both through the hosting layer; the store's revision
# volume replaced by an empty one (replace-revisions-store, above); a revocation that a stopped Mail left unconfirmed
# (partition-store, heal-store).
live a_revocation_is_not_held_up_by_a_slow_settings_update_that_has_mails_turn_at_the_engine
echo "PASS a revocation asked through the hosting layer while a change of the server's sensitivity, 12 seconds from being staged and asked through the hosting layer too, had Mail's turn at the engine: the withdrawal was owed at the engine before it had the turn, the change gave way and was recorded as pending, the two open sessions were over within 5 seconds of the request and no sign-in that began later than that was taken, the engine confirmed the revocation, and the change was made when it was asked again: $(value preempt) (E-16; review of PR 56)"
# Review of pull request 56, first finding (piece 8c-21; written 2026-12-27 and NOT run when it was added).
live mail_queued_for_a_removed_mailbox_is_not_delivered_to_a_new_holder_of_its_address
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS mail the transport took for a mailbox while the store was off the test network was not delivered to a new holder of the address: $(value address-reuse) (the mailbox was retired and its domain added by another organization, which got the address at once, while the transport still held the message; the transport's log shows the message returned on the store's refusal of the first mailbox's identifier; the new mailbox was empty, the new organization was refused the old delivery's diagnosis, the first holder's credential opened nothing, and mail sent afterwards was delivered to the new holder)"
# What the agents staged until here is read before one volume is emptied, and what they staged after it at the end (E-4).
bash "$harness" staged 3
live a_store_whose_revision_volume_was_replaced_gets_the_revision_in_force_again_with_nothing_asked
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS the store's workload was started again with an empty revision volume, its mailboxes and the transport's queue kept, and nothing was asked of Mail: Mail found by the renewal the new agent refused that the revision was not in force there, renewed it nowhere, staged and switched the same revision again under its number, and renewed it when all three programs ran it; the mail that was in the mailbox was still there and new mail was delivered: $(value volume) (E-7, E-28; review of PR 56)"
live a_revocation_mail_left_unconfirmed_is_owed_at_the_start_and_confirmed_by_the_recovery_when_the_store_is_back
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS a revocation recorded while the store was cut off the test network, and not confirmed when Mail stopped: a second adapter, started with every agent answering and only its keeper running, owed the withdrawal from Mail's tables before it renewed anything, and no program ran; with the store cut off again the recovery asked again by itself, with pauses; with the store back the engine confirmed the revocation and Mail renewed every lease, and nobody had asked for anything: $(value restart) (E-16; review of PR 56)"
# E-22 (pieces 8c-26 and 8c-30; written on 2026-12-27): an installation backed up with a message waiting in the transport,
# and restored into empty volumes and an empty database. Last, because the database of the run goes back too.
live an_installation_is_backed_up_with_mail_waiting_and_goes_on
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
bash "$harness" staged 1
bash "$harness" restore
live a_restored_installation_holds_every_mailbox_as_it_was_at_the_backup
if grep -q '^FAIL' "$work/state/out/live-requests.txt" 2>/dev/null; then cat "$work/state/out/live-requests.txt" >&2; fail "the harness could not do what a live case asked of it"; fi
echo "PASS a backup of the queue, the mailboxes and Mail's database, taken while a message to two members waited and another had reached one of its three recipients, was restored into empty volumes and an empty database: Mail put a revision made from its tables in force, each mailbox agreed with the backup on its folders, subscriptions, UID validity, next UID and each message's UID, flags, keywords, date, size and hash, and nothing from after the backup was there. The queue started on hold and stayed so when the transport was asked to try again and when it was killed; Mail listed the outstanding recipients and the mailboxes that one side has; after the release each outstanding recipient had the message once and the one that had it before the backup got nothing (E-22, on Compose): $(value restore)"
kill "$requests" 2>/dev/null || true
wait "$requests" 2>/dev/null || true
requests=
left=$(bash "$harness" settle) || fail "the transport still holds $left messages after the live cases"
bash "$harness" staged 1
bash "$harness" kill all
bash "$harness" control
bash "$harness" profile >/dev/null
echo "PASS after SIGKILL of all three workloads each agent starts its program again with the revision Mail put in force, and reports it; the hardening profile still holds"
searched=$(bash "$harness" leaks) || fail "a log of the run holds a secret"
echo "PASS no log line of the three programs, their agents or Mail's cases in the whole run holds a credential, as it is or in the base64 of a sign-in, a credential's hash or a private key: $searched (E-6, the log lines, Compose)"
fi   # the cases on Compose
if [ -n "$moves" ]; then
  docker build -q --target engine-a-live -t "$id-live:test" . >"$work/live.txt" 2>&1 || { tail -40 "$work/live.txt" >&2; fail "Mail's test binary could not be built"; }
  ENGINE_A_MAIL_IMAGE=$id-live:test bash tests/engine-a/moves.sh "$work/second" ${ENGINE_A_MOVES:-}
fi
if [ -n "$helm" ]; then bash tests/engine-a/helm.sh; fi
# E-20: with the engine taking mail inside the test network, no mail port of the run answers a container outside
# that network, and none answers at an address of the host. Written on 2026-12-26 and NOT run in the harness when
# it was added (tests/engine-a/README.md says what was run instead).
# It runs once, here at the end of the cases on Compose, with everything the run started: the PostgreSQL of the live
# cases, the probes, the keeper. With --helm-only the node is asked instead (tests/engine-a/helm.sh).
[ -n "$only" ] || bash tests/engine-a/reach.sh compose
bash "$harness" isolation

if [ -n "${ENGINE_A_EVIDENCE:-}" ]; then
  mkdir -p "$ENGINE_A_EVIDENCE"
  cp "$work/state/record.json" "$work/state/dns/queries.log" "$ENGINE_A_EVIDENCE/"
  [ -n "$only" ] || cp "$work/state/out/smoke.json" "$work/state/out/verdicts.txt" "$work/state/out/profile/profile.json" "$work/state/out/relay.json" "$work/state/out/relay-transcript.txt" "$work/state/out/signin.json" "$work/state/out/budget-counted.json" "$ENGINE_A_EVIDENCE/"
  [ ! -f "$work/state/k3s-run/out/relay.json" ] || { cp "$work/state/k3s-run/out/relay.json" "$ENGINE_A_EVIDENCE/relay-k3s.json"; cp "$work/state/k3s-run/out/relay-transcript.txt" "$ENGINE_A_EVIDENCE/relay-transcript-k3s.txt"; }
  [ -z "$measure" ] || cp "$work/state/out/measure/postfix.txt" "$ENGINE_A_EVIDENCE/postfix-capabilities.txt"
  [ ! -f "$work/state/out/helm.txt" ] || cp "$work/state/out/helm.txt" "$work/state/out/smoke-k3s.json" "$work/state/out/verdicts-k3s.txt" "$ENGINE_A_EVIDENCE/"
  [ ! -f "$work/state/out/profile-k3s/profile.json" ] || cp "$work/state/out/profile-k3s/profile.json" "$ENGINE_A_EVIDENCE/profile-k3s.json"
fi
echo "RECORD $(tr -d '\n' <"$work/state/record.json")"
if [ -n "$moves" ]; then
  echo "PASS the Engine A harness, the moves between two installations alone; the other cases are the other runs'"
elif [ -n "$only" ]; then
  echo "PASS the Engine A harness, the K3s leg alone: the 16 smoke cases and 7 of Mail's live cases on K3s with the revision $(cat "$ENGINE_A_REVISION/revision.sha256" 2>/dev/null || echo "in $ENGINE_A_REVISION"); the cases on Compose and Mail's other live cases are the other run's (bash tests/engine-a.sh)"
else
  echo "PASS the Engine A harness: 16 smoke cases on Compose${helm:+ and the same 16 on K3s} with the revision $(cat "$ENGINE_A_REVISION/revision.sha256" 2>/dev/null || echo "in $ENGINE_A_REVISION")"
fi
