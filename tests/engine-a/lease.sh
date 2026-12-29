#!/usr/bin/env bash
# The lease on Compose, without Mail (PRD 0093, E-29: "a program whose agent is stopped or hung takes no new work once
# its lease lapses"). Run by tests/engine-a.sh on a harness that is up, with the keeper renewing in the place of Mail.
# Test code only.
#
#   1. Each agent in turn is stopped where it stands (SIGSTOP from the runtime: it hangs, its program goes on). Within
#      5 seconds the program and everything it started are gone, ended by the watcher of the lease alone; the store
#      takes no sign-in and its open session is over, the transport greets nobody. Continued, the agent counts one
#      lapse and starts its program again with the keeper's next renewal.
#      An SMTP session that has already named its recipient by then is over too: its message is not taken.
#   2. Nobody renews (the keeper is stopped: Mail out of reach of every agent). Within 5 seconds no program runs. An
#      agent that is killed and starts again meanwhile starts nothing. With the keeper back, all three run again.
#   3. A renewal that is slow (1 second between the connection and the request, every time) stops nothing. The lease
#      counts from the connection, so what is tolerated is bounded: a renewal that is held back d seconds comes
#      max(1, d) + d seconds after the connection of the one before, which must stay below the 3 seconds of the lease.
#
# Every wait that decides something is the 5 seconds the requirement states; nothing else is timed.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
id=${ENGINE_A_ID:?the runner sets ENGINE_A_ID}
state=${ENGINE_A_STATE:?the runner sets ENGINE_A_STATE}
accounts=${ENGINE_A_ACCOUNTS:?the runner sets ENGINE_A_ACCOUNTS}
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
user="$(id -u):$(id -g)"
bound=5
fail() { echo "FAIL $*" >&2; exit 1; }
h() { bash "$here/harness.sh" "$@"; }
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.2f", b - a }'; }
gone_within() { # PART MOMENT: until the workload holds no process of its program; the seconds that took
  local left
  while :; do
    left=$(h programs "$1")
    [ -z "$left" ] && { since "$2"; return 0; }
    awk -v took="$(since "$2")" -v most="$bound" 'BEGIN { exit !(took > most) }' && { echo "FAIL $1 still runs $left, $(since "$2") s after the moment" >&2; return 1; }
    sleep 0.1
  done
}
until_after() { # MOMENT SECONDS: waits until that long after the moment
  while awk -v took="$(since "$1")" -v wanted="$2" 'BEGIN { exit !(took < wanted) }'; do sleep 0.2; done
}
checked() { # MOMENT UNTIL WHAT...: what the probe saw
  docker run --rm --network none --user "$user" -v "$here:/harness:ro" -v "$state/out/live:/out:ro" "$python" python -I -B /harness/probe.py check /out/probe-lease.jsonl "$1" "$bound" "$2" "${@:3}"
}
again() { # UNTIL WHAT...: waits until the probe has asked for each WHAT after UNTIL and it was taken, so that the check
  # that follows judges what the probe saw and not how soon after the moment it was asked (SMTP comes every 1.25 s).
  local what got
  for what in "${@:2}"; do
    case $what in smtp) got=greeted ;; sign-in) got=taken ;; session) got=open ;; esac
    for _ in $(seq 100); do
      awk -v end="$1" -v what="\"what\": \"$what\"" -v got="\"got\": \"$got\"" 'match($0, /"t": [0-9.]+/) && substr($0, RSTART + 5, RLENGTH - 5) + 0 > end + 0 && index($0, what) && index($0, got) { found = 1 } END { exit !found }' \
        "$state/out/live/probe-lease.jsonl" && continue 2
      sleep 0.2
    done
    return 0   # not taken again within 20 seconds: the check that follows says so
  done
}
asked() { # MOMENT WHAT...: waits until the probe has asked for each WHAT later than the bound after MOMENT, so that a program
  # that took it would be seen. One second beyond the bound is less than the 1.25 s between two SMTP sessions.
  local what
  for what in "${@:2}"; do
    for _ in $(seq 100); do
      awk -v from="$1" -v bound="$bound" -v what="\"what\": \"$what\"" 'match($0, /"t": [0-9.]+/) && substr($0, RSTART + 5, RLENGTH - 5) + 0 > from + bound && index($0, what) { found = 1 } END { exit !found }' \
        "$state/out/live/probe-lease.jsonl" && continue 2
      sleep 0.2
    done
    return 0   # not asked within 20 seconds: the check that follows says so
  done
}
lapses() { h leases | awk '{ for (i = 2; i <= NF; i++) if ($i ~ /^lapses=/) { sub("lapses=", "", $i); n[$1] = $i } } END { print n["postfix"], n["dovecot"], n["rspamd"] }'; }   # transport, store, filter: the agents answer in no fixed order
all_leased() { [ "$(h leases | grep -c 'running=True leased=True')" = 3 ]; }

mkdir -p "$state/out/live"
read -r address secret _ < <(grep -v -e '^#' -e '^[[:space:]]*$' "$accounts")
printf '{"address": "%s", "secret": "%s"}\n' "$address" "$secret" >"$state/out/live/probe-account-lease.json"
trap 'h probe stop lease >/dev/null 2>&1 || true; docker rm -f "$id-keeper-slow" "$id-under-way" >/dev/null 2>&1 || true' EXIT
h probe start lease probe-account-lease.json
for _ in $(seq 150); do
  taken=$(grep -c -e '"got": "greeted"' -e '"got": "taken"' -e '"got": "open"' "$state/out/live/probe-lease.jsonl" 2>/dev/null || true)
  [ "${taken:-0}" -ge 9 ] && break
  sleep 0.2
done
all_leased || { h leases >&2; fail "a program does not run under a lease although the keeper renews"; }

# 1. A hung agent.
for part in store transport filter; do
  read -r t0 s0 f0 <<<"$(lapses)"
  if [ "$part" = transport ]; then
    rm -f "$state/out/live/under-way".*
    docker run -d --name "$id-under-way" --network "${id}_engine" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true --read-only --env-file "$state/target.env" \
      -v "$here:/harness:ro" -v "$state/out/live:/out" "$python" python -I -B /harness/under-way.py "$address" /out/under-way.open /out/under-way.go >/dev/null
    for _ in $(seq 100); do [ ! -e "$state/out/live/under-way.open" ] || break; sleep 0.1; done
    [ -e "$state/out/live/under-way.open" ] || { docker logs "$id-under-way" >&2; fail "no session was under way"; }
  fi
  h hang "$part"
  moment=$(now)
  took=$(gone_within "$part" "$moment") || { h unhang "$part"; exit 1; }
  until_after "$moment" $((bound + 1))
  if [ "$part" = transport ]; then
    touch "$state/out/live/under-way.go"
    code=$(docker wait "$id-under-way") session=$(docker logs "$id-under-way" 2>&1)
    docker rm -f "$id-under-way" >/dev/null
    [ "$code" = 0 ] || { h unhang "$part"; fail "an SMTP session that had named its recipient when the lease ended: $session"; }
  fi
  case $part in store) asked "$moment" sign-in session ;; transport) asked "$moment" smtp ;; esac
  [ -z "$(h programs "$part")" ] || { h unhang "$part"; fail "the $part runs again although its agent hangs"; }
  h unhang "$part"
  end=$(now)
  h ready
  read -r t1 s1 f1 <<<"$(lapses)"
  case $part in
    store) again "$end" sign-in session; seen=$(checked "$moment" "$end" sign-in session); expected="$t0 $((s0 + 1)) $f0" ;;
    transport) again "$end" smtp; seen="$(checked "$moment" "$end" smtp); an SMTP session that had named its recipient was over and its message was not taken"; expected="$((t0 + 1)) $s0 $f0" ;;
    filter) seen="the transport and the store were left alone" expected="$t0 $s0 $((f0 + 1))" ;;
  esac
  [ "$t1 $s1 $f1" = "$expected" ] || fail "with the $part's agent hung the lapses went from $t0 $s0 $f0 to $t1 $s1 $f1 (transport, store, filter); only the $part's was to lapse, once"
  echo "PASS with the agent of the $part hung (SIGSTOP), its program and everything it started were gone $took s later, ended by the watcher of the lease without the agent; $seen; continued, the agent counted one lapse and started the program again with the next renewal, and the other two programs were not stopped (E-29)"
done

# 2. Nobody renews.
read -r t0 s0 f0 <<<"$(lapses)"
h keeper stop
moment=$(now)
took=
for part in store transport filter; do took="$took $part $(gone_within "$part" "$moment") s,"; done
until_after "$moment" $((bound + 1))
asked "$moment" smtp sign-in session
h kill store agents
for part in store transport filter; do [ -z "$(h programs "$part")" ] || fail "the $part runs although nobody renews its lease"; done
[ "$(h leases | grep -c 'running=False leased=False')" = 3 ] || { h leases >&2; fail "an agent reports a program or a lease although nobody renews"; }
h keeper start
end=$(now)
h ready
again "$end" smtp sign-in session
seen=$(checked "$moment" "$end" smtp sign-in session)
all_leased || { h leases >&2; fail "a program did not start again when its lease was renewed"; }
echo "PASS with nobody renewing (the keeper stopped: Mail out of reach of every agent) no program ran any more:$took after the last renewal at the latest; $seen; the store's agent, killed and started again meanwhile, started nothing; with renewals back all three programs run again (E-29)"

# 3. Slow renewals: a request that is held back one second, every time, stops nothing.
docker run -d --name "$id-keeper-slow" --network "${id}_engine" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true --read-only -e KEEPER_DELAY=1 \
  -v "$here:/harness:ro" -v "$state/secrets:/keys:ro" "$python" python -I -B /harness/keeper.py /keys postfix dovecot rspamd >/dev/null
for _ in $(seq 50); do [ "$(docker logs "$id-keeper-slow" 2>&1 | grep -c 'under a lease')" -ge 3 ] && break; sleep 0.2; done
[ "$(docker logs "$id-keeper-slow" 2>&1 | grep -c 'under a lease')" -ge 3 ] || fail "the slow keeper did not renew"
before=$(lapses)
h keeper stop
moment=$(now)
until_after "$moment" 15
all_leased || { h leases >&2; fail "a program whose renewals are slow lost its lease"; }
h keeper start
for _ in $(seq 50); do [ "$(docker logs "$id-keeper" 2>&1 | grep -c 'under a lease')" -ge 3 ] && break; sleep 0.2; done
docker rm -f "$id-keeper-slow" >/dev/null
[ "$(lapses)" = "$before" ] || fail "slow renewals stopped a program: the lapses went from $before to $(lapses)"
h probe stop lease
slow=$(docker run --rm --network none --user "$user" -v "$state/out/live:/out:ro" "$python" python -I -c '
import json, sys
since = float(sys.argv[1])
seen = [json.loads(line) for line in open("/out/probe-lease.jsonl") if line.strip()]
later = [entry for entry in seen if since <= entry["t"] <= since + 15]
refused = [entry for entry in later if entry["got"] not in ("greeted", "taken", "open")]
if refused or len(later) < 100: sys.exit("FAIL during slow renewals %d of %d attempts were not taken: %r" % (len(refused), len(later), refused[:3]))
print(len(later))' "$moment")
echo "PASS with every renewal held back 1 s between its connection and its request, for 15 s, no program was stopped and no lease lapsed (lapses $before before and after); all $slow attempts of the probe in that time were taken: SMTP sessions, sign-ins and the open session (E-29: no flapping on a slow renewal)"
