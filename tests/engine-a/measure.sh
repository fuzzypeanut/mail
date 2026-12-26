#!/usr/bin/env bash
# Measures which of Postfix's five listed capabilities it needs with the configuration and the volumes of a running
# harness (PRD 0093, order step 8: "a new measurement of the hardening profile with a rendered revision"). Run by
# tests/engine-a.sh --measure after the smoke cases, on the harness that is still up.
#
# The transport of the generated definition is stopped. In its place the same image runs with the same user, mounts,
# limits and network name, and with one capability fewer each time; never with one more. Two questions each:
#   used queue   the queue volume of the run, which Postfix has already set up: does it start, take mail from the
#                peer and hand it to the store, and send a signed reply to the peer?
#   new queue    a new, empty volume, as a Kubernetes claim is: does it start and take mail from the peer?
# It records, and changes nothing: hardening.json is the owner's and the operator's (owner decision 7).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
id=${ENGINE_A_ID:?the runner sets ENGINE_A_ID}
state=${ENGINE_A_STATE:?the runner sets ENGINE_A_STATE}
[[ $id =~ ^mail-engine-a-test-[a-z0-9]+$ ]] || { echo "FAIL the harness only manages names that begin with mail-engine-a-test-" >&2; exit 2; }
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
accounts=$(realpath "${ENGINE_A_ACCOUNTS:?the runner sets ENGINE_A_ACCOUNTS}")
net=${id}_engine variant=$id-measure user="$(id -u):$(id -g)"
all=(CHOWN DAC_OVERRIDE FOWNER SETGID SETUID)
# shellcheck disable=SC1091
. "$state/plan.env"
transport=$id-postfix-1
image=$(docker inspect -f '{{.Config.Image}}' "$transport")
smoke() { # smoke CASE...: exit code of the cases, their lines in the measurement's log
  docker run --rm --name "$id-client" --network "$net" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true --read-only \
    --tmpfs /tmp:size=16m --env-file "$state/target.env" -v "$here:/harness:ro" -v "$accounts:/accounts.txt:ro" -v "$state/senders.txt:/senders.txt:ro" -v "$state/peer:/peer" -v "$state/out/measure:/out" \
    "$python" python -I -B /harness/smoke.py "$@" >>"$state/out/measure/smoke.txt" 2>&1
}
answers() { # the two SMTP listeners greet within 20 seconds
  docker run --rm --network "$net" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true --read-only "$python" python -I -c '
import socket, sys, time
end = time.time() + 20
while time.time() < end:
    try:
        if all(socket.create_connection(("postfix", int(p)), timeout=2).recv(100).startswith(b"220") for p in sys.argv[1:]): sys.exit(0)
    except OSError: pass
    time.sleep(0.5)
sys.exit(1)' "$PLAN_SMTP_PORT" "$PLAN_SUBMISSION_PORT"
}
run() { # run QUEUE_VOLUME CAPABILITY...: the transport with exactly these capabilities, under the rest of the profile
  local queue=$1 add=(); shift
  for capability in "$@"; do add+=(--cap-add "$capability"); done
  docker rm -fv "$variant" >/dev/null 2>&1 || true
  docker run -d --name "$variant" --network "$net" --network-alias postfix --user 0:0 --read-only --cap-drop ALL "${add[@]}" \
    --security-opt no-new-privileges:true --memory 256m --cpus 0.5 --pids-limit 256 \
    --tmpfs /tmp:size=16m,mode=1777,uid=0,gid=0 --tmpfs /var/lib/postfix:size=32m,mode=0700,uid=995,gid=995 \
    -v "$queue:/var/spool/postfix" -v "${id}_postfix-revision:/revision:ro" -v "${id}_postfix-tls:/secrets/tls:ro" "$image" postfix -c /revision/current/postfix start-fg >/dev/null
}
measure() { # measure LABEL QUEUE(used|new) CAPABILITY...
  local label=$1 kind=$2 queue starts=no receives=- sends=- why=; shift 2
  if [ "$kind" = new ]; then
    queue=${id}_measure-queue
    docker volume rm "$queue" >/dev/null 2>&1 || true
    docker volume create "$queue" >/dev/null
  else
    queue=${id}_postfix-queue
  fi
  run "$queue" "$@"
  if answers; then
    starts=yes
    address=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$variant")
    docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work" "$python" \
      python -I -B /mail/tests/engine-a/tool.py zone /work/plan.env /work/secrets /work/dns/zone.json "$address" 192.0.2.25 >/dev/null
    if smoke receive-in-each-organization; then receives=yes; else receives=no; fi
    if [ "$kind" = used ]; then if smoke reply-reaches-the-peer-signed; then sends=yes; else sends=no; fi; fi
  fi
  if [ "$starts$receives$sends" != yesyesyes ] && [ "$starts$receives$sends" != yesyes- ]; then
    why=$(docker logs "$variant" 2>&1 | grep -E 'fatal|panic|Permission denied|Operation not permitted|not owned|warning: ' | grep -v 'SSL_accept' | head -2 | sed -E 's/^[A-Z][a-z]{2} +[0-9]+ [0-9:]+ [^ ]+ //' | tr '\n' ';' | cut -c1-260 || true)
  fi
  docker logs "$variant" >"$state/out/measure/$label-$kind-queue.log" 2>&1 || true
  docker rm -fv "$variant" >/dev/null 2>&1 || true
  [ "$kind" = used ] || docker volume rm "$queue" >/dev/null 2>&1 || true
  printf 'MEASURED postfix %-22s %-10s starts=%-3s receives=%-3s sends=%-3s %s\n' "$label" "$kind-queue" "$starts" "$receives" "$sends" "$why" | tee -a "$state/out/measure/postfix.txt"
}

mkdir -p "$state/out/measure"
: >"$state/out/measure/postfix.txt"
: >"$state/out/measure/smoke.txt"
docker stop -t 10 "$transport" >/dev/null
restore() {
  docker rm -fv "$variant" >/dev/null 2>&1 || true
  docker volume rm "${id}_measure-queue" >/dev/null 2>&1 || true
}
trap restore EXIT
for kind in used new; do
  measure "all-five" "$kind" "${all[@]}"
  for without in "${all[@]}"; do
    kept=()
    for capability in "${all[@]}"; do [ "$capability" = "$without" ] || kept+=("$capability"); done
    measure "without-$without" "$kind" "${kept[@]}"
  done
done
restore
trap - EXIT
# The transport of the generated definition again, through the checks, and the resolver's records with its address.
ENGINE_A_ID=$id ENGINE_A_STATE=$state bash "$here/harness.sh" restart transport
grep -q 'all-five *used-queue *starts=yes receives=yes sends=yes' "$state/out/measure/postfix.txt" \
  || { echo "FAIL the control did not pass: with all five capabilities the transport must start, receive and send" >&2; exit 1; }
echo "PASS Postfix was measured with each of its five capabilities removed in turn, on the used queue and on a new one; the table is above"
