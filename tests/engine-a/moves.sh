#!/usr/bin/env bash
# A domain moves between two installations of Engine A (PRD 0093, E-25 and E-30 to E-33). Test code only, called by
# tests/engine-a.sh while its harness runs.
#
# The second installation is another run of harness.sh beside the first: its own network (198.51.100.0/24), volumes,
# names, keys, resolver, registry and peer. Its first revision is the first installation's with the addresses of its own
# network. The two do not reach each other. Only the container of the cases (Mail) is on both networks.
#
#   ENGINE_A_ID, ENGINE_A_STATE, ENGINE_A_REVISION, ENGINE_A_SENDERS, ENGINE_A_MAIL_IMAGE   as for the first installation
#   moves.sh DIRECTORY [CASE...]    DIRECTORY: a private directory for the second installation. Cases: conformance move planted queue
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
harness=$here/harness.sh
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
user="$(id -u):$(id -g)"
id=${ENGINE_A_ID:?} state=${ENGINE_A_STATE:?} work=${1:?a directory for the second installation}
shift
[ $# -gt 0 ] || set -- conformance move planted queue
export ENGINE_A_SECOND_ID=${id}second ENGINE_A_SECOND_STATE=$work/state
mkdir -p "$ENGINE_A_SECOND_STATE"
second() { env ENGINE_A_ID="$ENGINE_A_SECOND_ID" ENGINE_A_STATE="$ENGINE_A_SECOND_STATE" ENGINE_A_REVISION="$work/revision" ENGINE_A_NETWORK=198.51.100 bash "$harness" "$@"; }
fail() { echo "FAIL $*" >&2; exit 1; }
requests=
cleanup() {
  code=$?
  [ -z "$requests" ] || kill "$requests" 2>/dev/null || true
  if [ "$code" != 0 ]; then echo "--- the second installation" >&2; second logs 40 2>&1 | grep -v 'no score registered\|level=debug' | tail -100 >&2 || true; fi
  second down || true
  exit "$code"
}
trap cleanup EXIT

docker run --rm --network none --user "$user" -v "$here:/harness:ro" -v "${ENGINE_A_REVISION:?}:/base:ro" -v "$work:/work" "$python" \
  python -I -B /harness/revise.py make /base /work/revision second
second up
echo "PASS a second installation runs beside the first, with a network, volumes, names and keys of its own"

# What a case can not do itself it asks for by leaving a file, as in tests/engine-a.sh. A name that begins with
# "second-" is about the second installation.
plant() { # one difference in the target's store: ITEM MAILBOX
  local item=$1 mailbox=$2 store=$ENGINE_A_SECOND_ID-dovecot-1
  local user=$mailbox@mailbox.invalid
  store() { docker exec -i "$store" doveadm -c /revision/current/dovecot/dovecot.conf "$@"; }
  message() { printf 'From: <peer@peer.test>\r\nSubject: Planted\r\n\r\nA planted message.\r\n'; }
  files() { # changes the maildir's files, which no program of the store does: content or received, of one message
    docker run --rm --network none --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges:true --read-only -v "${ENGINE_A_SECOND_ID}_dovecot-mail:/volume" \
      "$python" python -I -c '
import os, pathlib, sys
what, mailbox = sys.argv[1:]
homes = [path for path in pathlib.Path("/volume").rglob(mailbox) if path.is_dir()]
assert len(homes) == 1, homes
found = sorted(path for path in homes[0].rglob("*") if path.is_file() and path.parent.name in ("cur", "new"))
path = found[0]
stat = os.stat(path)
if what == "content":
    data = path.read_bytes()
    assert b"synthetic" in data
    with open(path, "r+b") as file: file.write(data.replace(b"synthetic", b"synthetiC"))
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
else:
    os.utime(path, (stat.st_atime, stat.st_mtime - 3600))
for cache in homes[0].rglob("dovecot.index.cache"): cache.unlink()' "$item" "$mailbox"
  }
  case $item in
    flag) store flags add -u "$user" '\Draft' mailbox INBOX uid 1 ;;
    keyword) store flags add -u "$user" Planted mailbox INBOX uid 1 ;;
    subscription) store mailbox subscribe -u "$user" Work ;;
    special) store mailbox metadata set -u "$user" Work /private/specialuse '\Archive' ;;
    validity) store mailbox update -u "$user" --uid-validity 4242 Work ;;
    next) store mailbox update -u "$user" --min-next-uid 500 INBOX ;;
    extra) message | store save -u "$user" -m INBOX ;;
    missing) store expunge -u "$user" mailbox INBOX uid 1 ;;
    uid) message | store save -u "$user" -m INBOX; store expunge -u "$user" mailbox INBOX uid 1 ;;
    content | received) files "$item" ;;
    folderextra) store mailbox create -u "$user" Planted ;;
    foldermissing) store mailbox delete -u "$user" Empty ;;
    *) return 1 ;;
  esac
}
renumber() { # the queue file of a deferred message gets another identifier: OLD-NEW, in the first installation
  docker run --rm --network none --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges:true --read-only -v "${id}_postfix-queue:/volume" "$python" python -I -c '
import pathlib, re, sys
old, new = sys.argv[1].split("-")
assert re.fullmatch("[0-9A-F]+", old) and re.fullmatch("[0-9A-F]+", new)
moved = 0
for queue in ("deferred", "defer"):
    source, target = pathlib.Path("/volume", queue, old[0], old), pathlib.Path("/volume", queue, new[0], new)
    if not source.exists(): continue
    assert not target.exists()
    if not target.parent.is_dir():
        import os
        target.parent.mkdir(mode=0o700); there = source.parent.stat(); os.chown(target.parent, there.st_uid, there.st_gid)
    source.rename(target); moved += queue == "deferred"
assert moved == 1' "$1"
}
live=$state/out/live
mkdir -p "$live"
: >"$state/out/move-requests.txt"
(
  while :; do
    for request in "$live"/kill-* "$live"/partition-* "$live"/heal-* "$live"/flush-* "$live"/peer-* "$live"/renumber-* "$live"/second-*; do
      [ -e "$request" ] || continue
      name=$(basename "$request") on=first
      wanted=$name
      case $name in second-*) on=second wanted=${name#second-} ;; esac
      if [ $on = second ]; then of=$ENGINE_A_SECOND_ID at=$ENGINE_A_SECOND_STATE; ask() { second "$@"; }; else of=$id at=$state; ask() { bash "$harness" "$@"; }; fi
      (
        set -e
        case $wanted in
          kill-*) ask kill "${wanted#kill-}" agents ;;
          partition-*) ask partition "${wanted#partition-}" ;;
          heal-*) ask heal "${wanted#heal-}" ;;
          flush-transport) docker exec "$of-postfix-1" postkick -c /revision/current/postfix public qmgr DFA ;;
          peer-accepts-*) touch "$at/peer/${wanted#peer-}" ;;
          renumber-*) renumber "${wanted#renumber-}" ;;
          plant-*) rest=${wanted#plant-}; plant "${rest%%-*}" "${rest#*-}" ;;
          *) false ;;
        esac
      ) >>"$state/out/move-requests.txt" 2>&1 || echo "FAIL $name" >>"$state/out/move-requests.txt"
      date +%s.%N >"$live/done-$name"
      rm -f "$request"
    done
    sleep 0.05
  done
) &
requests=$!
failed=
moving() { # one live case of src/engine/a/live/moves.rs. The cases do not need each other: the next one runs all the same.
  local wrong=
  : >"$state/out/move-requests.txt"
  bash "$harness" move "engine::a::live::moves::$1" >"$state/out/live-$1.txt" 2>&1 || wrong="the case $1 failed"
  grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored' "$state/out/live-$1.txt" || wrong=${wrong:-"the case $1 did not run"}
  if grep -q '^FAIL' "$state/out/move-requests.txt"; then wrong=${wrong:-"the harness could not do what the case $1 asked of it"}; fi
  [ -n "$wrong" ] || return 0
  grep -v 'the lease of' "$state/out/live-$1.txt" | tail -60 >&2
  echo "--- what the case asked of the harness" >&2; tail -40 "$state/out/move-requests.txt" >&2
  for on in "$id" "$ENGINE_A_SECOND_ID"; do for program in postfix dovecot; do echo "--- $on $program" >&2; docker logs --tail 60 "$on-$program-1" 2>&1 | cut -c1-300 >&2; done; done
  failed="$failed$wrong; "; echo "FAIL $wrong" >&2
  return 1
}
seen() { tr -d '\n' <"$live/$1.json" | tr -s ' '; }
for case in "$@"; do
  case $case in
    conformance)
      # E-24: one transcript file against two targets, each asked on its own network. Both run the revision of the
      # settings fixture here. The second is Engine A too, so no difference is expected and none is approved.
      transcripts=$root/tests/engine/conformance
      for target in first second; do
        on=$state name=$id; [ $target = first ] || { on=$ENGINE_A_SECOND_STATE name=$ENGINE_A_SECOND_ID; }
        docker run --rm --name "$name-conformance" --network "${name}_engine" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
          -v "$transcripts:/conformance:ro" -v "$on/target.env:/target.env:ro" -v "${ENGINE_A_ACCOUNTS:?}:/accounts.txt:ro" -v "$state/out:/out" "$python" \
          python -I -B /conformance/conformance.py run /conformance/transcripts.json /target.env /accounts.txt "engine-a-$target" "/out/conformance-$target.json"
      done
      docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$state/out:/out:ro" "$python" python -I -B /mail/tests/engine/conformance/conformance.py judge \
        /mail/tests/engine/conformance/transcripts.json /mail/tests/engine/conformance/differences.json /mail/prds/Todo/0093-mail-hosting-engines.md /out/conformance-first.json /out/conformance-second.json \
        || fail "the two targets do not behave the same"
      echo "PASS one transcript file ran against two targets, two installations of Engine A, and each transcript was judged (E-24)" ;;
    move)
      moving a_domain_moves_and_moves_back_with_mail_arriving_a_member_at_work_and_mail_killed_at_every_step \
        && echo "PASS a domain moved to the second installation while Mail was killed at every point of every step, before the switch, in its transaction and after it, and the target's store and transport were killed too; and it moved back undisturbed. A sender with a message every 100 ms and a member with an APPEND, a flag, an expunge, a folder and a submission in turn were at work the whole time: nothing accepted is missing or there twice, nothing expunged returned, each refused change was taken in the end, and no moment had two writers (E-25, E-30, E-32): $(seen move)" || true ;;
    planted)
      moving a_planted_difference_in_each_item_stops_the_move_before_its_switch \
        && echo "PASS each planted difference in the target's store stopped the move before its switch, with the source as the writer, and without one the move went on; identical messages delivered twice and appended twice stayed two (E-31): $(seen move-planted)" || true ;;
    queue)
      moving recipients_outstanding_at_the_hold_are_delivered_once_and_an_uncertain_one_only_by_the_operators_word \
        && echo "PASS recipients that waited in the source's queue were delivered once, counted at the peers by delivery ID; two whose answer was lost were reported and sent again only by the operator's word; and two deliveries under one queue identifier, with the same recipient and bytes, stayed two (E-33): $(seen move-queue)" || true ;;
    *) fail "no case named $case" ;;
  esac
done
[ -z "$failed" ] || fail "${failed%; }"
kill "$requests" 2>/dev/null || true
wait "$requests" 2>/dev/null || true
requests=
second staged 1
second isolation
echo "PASS the second installation's network is internal, publishes no port and asked its resolver for nothing else"
