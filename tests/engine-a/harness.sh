#!/usr/bin/env bash
# The Engine A test harness (PRD 0093, order step 8, piece 8d). Test code only: it starts the three Engine A
# workloads from the generated Compose definition, with the images of the engine image lock, on one internal Docker
# network with no published port, beside a synthetic peer mail server and a test resolver. README.md describes it.
#
#   ENGINE_A_ID        a name that begins with mail-engine-a-test-. Everything this creates in Docker is named
#                      $ENGINE_A_ID-* or ${ENGINE_A_ID}_*, and nothing else is touched.
#   ENGINE_A_STATE     a private directory for the files of one run: the image record, the generated definitions,
#                      the test keys, the resolver's zone and query log, the peer's mail, target.env
#   ENGINE_A_REVISION  the revision directory the workloads run: what the renderer's writer wrote (tests/engine-a.sh
#                      renders the two-organization settings fixture; there is no hand-written revision)
#   ENGINE_A_SENDERS   the blocked senders of the settings fixture (senders.txt), for the smoke case that uses them
#   ENGINE_A_TLS       a directory with cert.pem and key.pem for the engine, in place of the certificate made here
#   ENGINE_A_OVERRIDE  a second Compose file, for the tests that show a changed definition is refused before start
#
#   harness.sh up | down | running | profile | isolation | kill PART [agents] | kill-staging PART | restart PART | stop PART | start PART | settle |
#              backup | restore | backup-files PREFIX | restore-files PREFIX | database [tls] | control | mail TEST... [NAME=value...] | move TEST... [NAME=value...] | staged [AT_LEAST] |
#              keeper start [DELAY] | keeper stop | leases | programs PART | hang PART | unhang PART |
#              partition PART|mail | heal PART|mail | probe start NAME ACCOUNT | probe stop NAME |
#              publish [ADDRESS [PEER_ADDRESS [MAIL_ADDRESS]]] | queued DOMAIN | relayed NAME | verdict SUBJECT [SYMBOL ...] | disable ADDRESS | revoke ADDRESS | logs [LINES]
# The verbs are those of the transcript suite's adapter interface (tests/engine/transcripts/README.md, PRD 0094),
# and "up" writes the same target.env. PART is transport, store, filter or all. Linux AMD64 only.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
id=${ENGINE_A_ID:?the runner sets ENGINE_A_ID}
state=${ENGINE_A_STATE:?the runner sets ENGINE_A_STATE}
[[ $id =~ ^mail-engine-a-test-[a-z0-9]+$ ]] || { echo "FAIL the harness only manages names that begin with mail-engine-a-test-" >&2; exit 2; }
revision=${ENGINE_A_REVISION:-}
[ -z "$revision" ] || revision=$(cd "$revision" && pwd)
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# The registry of the test network: the CNCF Distribution registry 3.0.0 (Apache-2.0), unmodified, used in tests only.
registry_image=registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e
platform=linux/amd64
# The test network's addresses are from the range reserved for documentation (192.0.2.0/24), which is routed nowhere.
# The resolver's address is the one a revision names for the filter.
# A second installation beside it (the cases that move a domain, E-25 and E-30 to E-33) is another run of "up" with
# ENGINE_A_NETWORK=198.51.100, the next range for documentation, and with an ID, a state directory and a revision of its own.
network=${ENGINE_A_NETWORK:-192.0.2}
[ "$network" = 192.0.2 ] || [ "$network" = 198.51.100 ] || { echo "FAIL the harness only uses the documentation ranges 192.0.2 and 198.51.100" >&2; exit 2; }
subnet=$network.0/24 resolver=$network.53 peer_address=$network.25 mail_address=$network.40
net=${id}_engine registry=$id-registry dns=$id-dns peer=$id-peer database=$id-db keeper=$id-keeper
built=$registry:5000/postfix built_agent=$registry:5000/agent
# The PostgreSQL of the live cases, the one of tests/run.sh. Synthetic data; it leaves with the run.
postgres=postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
user="$(id -u):$(id -g)"
confined=(--cap-drop ALL --security-opt no-new-privileges:true --read-only)
fail() { echo "FAIL $*" >&2; exit 1; }
workload() { echo "$id-$1-1"; }
tool() { # a tool of tools/engine with its arguments; the repository and the run's files are read-only
  docker run --rm -i --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work:ro" "$python" python -I -B "/mail/tools/engine/$1" "${@:2}"
}
helper() { # tests/engine-a/tool.py with its arguments, without a network
  docker run --rm -i --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work" "$python" python -I -B /mail/tests/engine-a/tool.py "$@"
}
definition=(-f "$state/generated/compose.yaml")
[ -z "${ENGINE_A_OVERRIDE:-}" ] || definition+=(-f "$ENGINE_A_OVERRIDE")
compose() { docker compose -p "$id" "${definition[@]}" --profile engine-a "$@"; }
containers() { # containers transport|store|filter|all, and for stop and start also resolver (the test resolver)
  case $1 in
    resolver) echo "$dns" ;;
    transport) workload postfix ;;
    store) workload dovecot ;;
    filter) workload rspamd ;;
    all) echo "$(workload postfix) $(workload dovecot) $(workload rspamd)" ;;
    *) echo "FAIL unknown part: $1" >&2; return 2 ;;
  esac
}
starts() { # docker start for those of containers: first the ones whose address "heal" has fixed
  # A stopped container gives its address back, and one without a fixed address takes the lowest that is free. Started
  # first it could take the fixed address of another, which then does not start ("Address already in use").
  local c fixed=() free=()
  for c in $(containers "$1"); do
    if [ -n "$(docker inspect -f "{{with (index .NetworkSettings.Networks \"$net\").IPAMConfig}}{{.IPv4Address}}{{end}}" "$c")" ]; then fixed+=("$c"); else free+=("$c"); fi
  done
  docker start "${fixed[@]}" "${free[@]}" >/dev/null
}
queue() { docker exec "$(workload postfix)" postqueue -c /revision/current/postfix -j; }
ready() { # every listener of the revision answers, asked from inside the test network
  # shellcheck disable=SC1091
  . "$state/plan.env"
  docker run --rm --network "$net" --user "$user" "${confined[@]}" "$python" python -I -c '
import socket, ssl, sys, time
smtp, submission, imaps = (int(a) for a in sys.argv[1:4])
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); tls.check_hostname = False; tls.verify_mode = ssl.CERT_NONE
def greeting(host, port):
    with socket.create_connection((host, port), timeout=3) as s: return s.recv(200).startswith(b"220")
def imap(host, port):
    with tls.wrap_socket(socket.create_connection((host, port), timeout=3)) as s: return s.recv(200).startswith(b"* OK")
def open_port(host, port):
    socket.create_connection((host, port), timeout=3).close(); return True
checks = {"transport %d" % smtp: lambda: greeting("postfix", smtp), "transport %d" % submission: lambda: greeting("postfix", submission),
          "store %d" % imaps: lambda: imap("dovecot", imaps), "store 2424": lambda: open_port("dovecot", 2424),
          "filter 11332": lambda: open_port("rspamd", 11332)}
end, waiting = time.time() + 90, dict(checks)
while waiting and time.time() < end:
    for name in list(waiting):
        try:
            if waiting[name](): del waiting[name]
        except (OSError, ssl.SSLError): pass
    if waiting: time.sleep(0.5)
if waiting: sys.exit("not ready: " + ", ".join(sorted(waiting)))
' "$PLAN_SMTP_PORT" "$PLAN_SUBMISSION_PORT" "$PLAN_IMAPS_PORT" || { "$0" logs 40 >&2; fail "the engine did not become ready"; }
}
agents() { # every agent takes connections on its control port (a program without a lease does not run, its agent does)
  docker run --rm --network "$net" --user "$user" "${confined[@]}" "$python" python -I -c '
import socket, sys, time
end, waiting = time.time() + 90, {"postfix", "dovecot", "rspamd"}
while waiting and time.time() < end:
    for name in list(waiting):
        try: socket.create_connection((name, 2610), timeout=3).close(); waiting.discard(name)
        except OSError: pass
    if waiting: time.sleep(0.3)
if waiting: sys.exit("no agent answers at: " + ", ".join(sorted(waiting)))' || { "$0" logs 40 >&2; fail "an agent did not come back"; }
}
keep() { # the keeper of the leases, in the place of Mail (keeper.py); $1: seconds every renewal is held back
  docker rm -f "$keeper" >/dev/null 2>&1 || true
  docker run -d --name "$keeper" --network "$net" --user "$user" "${confined[@]}" -e "KEEPER_DELAY=${1:-0}" -v "$here:/harness:ro" -v "$state/secrets:/keys:ro" \
    "$python" python -I -B /harness/keeper.py /keys postfix dovecot rspamd >/dev/null
}
admit() { # the checks that run before every start: the image references against the lock, and the hardening profile
  docker compose "${definition[@]}" --profile engine-a config --format json >"$state/compose.json"
  tool images.py admit /mail --image-record /work/record.json --compose-json /work/compose.json
  tool definitions.py hardening /mail --compose-json /work/compose.json
  # The project name keeps this run's containers apart from every other. It must change nothing else.
  compose config --format json >"$state/compose-project.json"
  docker run --rm --network none --user "$user" -v "$state:/work:ro" "$python" python -I -c '
import json, sys
checked = json.load(open("/work/compose.json"))
started = json.loads(open("/work/compose-project.json").read().replace("\"" + sys.argv[1] + "_", "\"" + checked["name"] + "_"))
started["name"] = started["name"].replace(sys.argv[1], checked["name"])
sys.exit(0 if started == checked else "FAIL the definition that would be started is not the one that was checked")' "$id"
}

publish() { # the resolver's records, with the address the transport has now, or the one given (the Helm leg's pod)
  local address=${1:-}
  [ -n "$address" ] || address=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$(workload postfix)")
  [[ $address =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "the transport has no address to publish"
  helper zone /work/plan.env /work/secrets /work/dns/zone.json "$address" "${2:-$peer_address}" "${3:-$mail_address}"
}
database() { # the PostgreSQL of the live cases, started once
  [ -z "$(docker ps -q --filter "name=^/$database$")" ] || return 0
  docker rm -f "$database" >/dev/null 2>&1 || true
  docker run -d --name "$database" --network "$net" --network-alias db --user 999:999 --cap-drop ALL --security-opt no-new-privileges:true --read-only \
    --tmpfs /data:size=512m,uid=999,gid=999,mode=0700 --tmpfs /var/run/postgresql:size=1m,uid=999,gid=999 --tmpfs /tmp:size=16m \
    -e PGDATA=/data/pg -e POSTGRES_PASSWORD=synthetic-live-database -e POSTGRES_DB=fp_mail "$postgres" >/dev/null
  for _ in $(seq 200); do
    docker exec "$database" pg_isready -q -h db -U postgres 2>/dev/null && break
    sleep 0.3
  done
  docker exec "$database" pg_isready -q -h db -U postgres || fail "the PostgreSQL of the live cases did not start"
  # Mail's migrations name the runtime role of a deployment. Here the cases connect as the owner.
  docker exec "$database" psql -X -q -U postgres -d fp_mail -v ON_ERROR_STOP=1 -c 'CREATE ROLE fp_mail_runtime NOLOGIN' >/dev/null
}
backup_files() { # the set of a backup, with the workloads stopped by the caller; $1: what the names of the volumes begin with
  rm -rf "$state/backup"; mkdir -p "$state/backup"
  for volume in postfix-queue dovecot-mail; do
    docker run --rm --network none --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true --read-only -v "$1$volume:/volume:ro" \
      "$python" python -I -c 'import sys, tarfile
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive: archive.add("/volume", arcname=".")' >"$state/backup/$volume.tar"
  done
  docker exec "$database" pg_dump -U postgres -Fc fp_mail >"$state/backup/mail.dump"
}
restore_files() { # that set put into emptied volumes and an empty database, the same way
  [ -s "$state/backup/mail.dump" ] || fail "there is no backup to restore"
  for volume in postfix-revision dovecot-revision rspamd-revision postfix-queue dovecot-mail; do
    docker run --rm --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --security-opt no-new-privileges:true --read-only \
      -v "$1$volume:/volume" -v "$root:/mail:ro" "$python" python -I -B /mail/tests/engine-a/tool.py empty "${volume%%-*}"
  done
  for volume in postfix-queue dovecot-mail; do
    docker run --rm -i --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --security-opt no-new-privileges:true --read-only \
      -v "$1$volume:/volume" "$python" python -I -c 'import sys, tarfile
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive: archive.extractall("/volume", filter="fully_trusted")' <"$state/backup/$volume.tar"
  done
  docker exec "$database" psql -X -q -U postgres -d postgres -v ON_ERROR_STOP=1 -c 'DROP DATABASE fp_mail WITH (FORCE)' -c 'CREATE DATABASE fp_mail' >/dev/null
  docker exec -i "$database" pg_restore -U postgres -d fp_mail --exit-on-error <"$state/backup/mail.dump"
}

case ${1:-} in
  up)
    [ "$(docker info --format '{{.OSType}}/{{.Architecture}}')" = linux/x86_64 ] || fail "the harness runs on Linux AMD64 only"
    # The Postfix image is deployed by the digest of the manifest that was built and pushed. The Docker engine knows
    # that digest only with the containerd image store; with the older store it would have to pull the image back
    # from the registry, and for that the registry would need a port published on the host. None is published.
    [ -n "$revision" ] || fail "ENGINE_A_REVISION names no revision directory; tests/engine-a.sh renders one"
    docker info --format '{{.DriverStatus}}' | grep -q io.containerd.snapshotter \
      || fail "the Docker engine does not use the containerd image store; without it the harness would need a published registry port, which it never opens"
    mkdir -p "$state/dns" "$state/peer" "$state/secrets" "$state/out"
    cat "${ENGINE_A_SENDERS:-/dev/null}" >"$state/senders.txt"   # the fixture's blocked senders, whose domains become empty zones
    # So do the other synthetic domains the live cases and the contract fixtures name: senders that publish nothing,
    # and domains that Mail hosts only during a case. A name outside every zone would fail the isolation check.
    for extra in notblocked-server.test elsewhere.test live.test revoke.test burst.test stall.test turn.test lease.test partial.test blocked-organization.test blocked.test third.test unhosted.test checker-refused.test ledger-full.test move.test plant.test carry.test stays.test owed.test server-list.test organization-list.test member-list.test restore.test restore-second.test \
      bucher.test notspammer.test other.test spammer.test strasse.test xn--bcher-kva.test xn--notbcher-95a.test xn--r8jz45g.test xn--strae-oqa.test; do   # the second line: the match table of blocked senders
      grep -qF -- "@$extra" "$state/senders.txt" || echo "someone@$extra" >>"$state/senders.txt"
    done
    docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$revision:/input:ro" "$python" \
      python -I -B /mail/tests/engine-a/tool.py plan /input >"$state/plan.env"
    # shellcheck disable=SC1091
    . "$state/plan.env"
    # The revision connects to the other workloads by the names and ports of the profile's links, and to nothing else.
    docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$revision:/input:ro" "$python" \
      python -I -B /mail/tests/engine-a/tool.py links /mail /input
    [ "$PLAN_RESOLVER" = "$resolver" ] || fail "the revision names the resolver $PLAN_RESOLVER; the test resolver is at $resolver"
    docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$revision:/input:ro" -v "$state/secrets:/out" "$python" \
      python -I -B /mail/tests/engine-a/tool.py keys /input /out "$id"
    # The service suite with Engine A as the provider (tests/run.sh, E-11) has an authority of its own, which its Mail
    # trusts for this provider: the store and the transport then show the certificate the suite made for them.
    [ -z "${ENGINE_A_TLS:-}" ] || cp "$ENGINE_A_TLS/cert.pem" "$ENGINE_A_TLS/key.pem" "$state/secrets/tls/"

    # One internal network. It carries the labels Compose gives its own networks, so that Compose joins the workloads
    # to it as the network "engine" of the generated definition; made here only to give it fixed synthetic addresses.
    docker network create --internal --subnet "$subnet" --label com.docker.compose.project="$id" \
      --label com.docker.compose.network=engine "$net" >/dev/null \
      || fail "the test network $subnet could not be made; another run of the harness may hold it (run one at a time)"
    [ "$(docker network inspect -f '{{.Internal}}' "$net")" = true ] || fail "the test network is not internal"
    echo '{"zones": [], "records": {}}' >"$state/dns/zone.json"
    : >"$state/dns/queries.log"
    docker run -d --name "$dns" --network "$net" --ip "$resolver" --user "$user" "${confined[@]}" \
      --sysctl net.ipv4.ip_unprivileged_port_start=53 -v "$here:/harness:ro" -v "$state/dns:/dns" \
      "$python" python -I -B /harness/dns.py /dns/zone.json /dns/queries.log >/dev/null
    docker run -d --name "$registry" --network "$net" "${confined[@]}" --tmpfs /var/lib/registry:size=1g \
      -e OTEL_TRACES_EXPORTER=none "$registry_image" >/dev/null

    # The Postfix image, from the pinned inputs: the build fails if a package differs from its recorded hash. It is
    # pushed from inside the test network to the registry there, and recorded for this run.
    # No attestation beside the image: what is pushed and recorded is one image manifest (push.py refuses anything else).
    # BuildKit adds a provenance attestation by default and would write an index; the variable turns that off and,
    # unlike --provenance=false, is also accepted by the classic builder, which never writes one.
    BUILDX_NO_DEFAULT_ATTESTATIONS=1 docker build -q --platform "$platform" -t "$built:build" -f "$root/tools/parity/postfix.Dockerfile" "$root/tools/parity" \
      >"$state/out/build.txt" 2>&1 || { cat "$state/out/build.txt" >&2; fail "the Postfix image could not be built from the pinned inputs"; }
    docker save -o "$state/postfix.tar" "$built:build"
    for _ in $(seq 100); do
      docker run --rm --network "$net" --user "$user" "${confined[@]}" "$python" python -I -c '
import http.client, sys
c = http.client.HTTPConnection(sys.argv[1], timeout=2); c.request("GET", "/v2/"); sys.exit(0 if c.getresponse().status == 200 else 1)' \
        "$registry:5000" 2>/dev/null && break
      sleep 0.3
    done
    digest=$(docker run --rm --network "$net" --user "$user" "${confined[@]}" -v "$here:/harness:ro" -v "$state/postfix.tar:/image.tar:ro" \
      "$python" python -I -B /harness/push.py /image.tar "$registry:5000" postfix build)
    rm -f "$state/postfix.tar"
    [ "$digest" = "$(docker image inspect -f '{{.Id}}' "$built:build")" ] || fail "the registry's digest $digest is not the image the engine built"
    docker image inspect "$built@$digest" >/dev/null || fail "the Docker engine does not know the built image by its digest"
    # The agent image, the same way: one stage of the repository's Dockerfile, from the source files the lock names
    # with their hashes (images.py verify refuses the lock if one of them changed without it).
    BUILDX_NO_DEFAULT_ATTESTATIONS=1 docker build -q --platform "$platform" --target engine-a-agent -t "$built_agent:build" "$root" \
      >"$state/out/build-agent.txt" 2>&1 || { tail -40 "$state/out/build-agent.txt" >&2; fail "the agent image could not be built"; }
    docker save -o "$state/agent.tar" "$built_agent:build"
    agent_digest=$(docker run --rm --network "$net" --user "$user" "${confined[@]}" -v "$here:/harness:ro" -v "$state/agent.tar:/image.tar:ro" \
      "$python" python -I -B /harness/push.py /image.tar "$registry:5000" agent build)
    rm -f "$state/agent.tar"
    [ "$agent_digest" = "$(docker image inspect -f '{{.Id}}' "$built_agent:build")" ] || fail "the registry's digest $agent_digest is not the agent image the engine built"
    docker image inspect "$built_agent@$agent_digest" >/dev/null || fail "the Docker engine does not know the agent image by its digest"
    tool images.py record /mail "postfix=$built@$digest" "agent=$built_agent@$agent_digest" >"$state/record.json"
    docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work" "$python" \
      python -I -B /mail/tools/engine/definitions.py generate /mail /work/generated --image-record /work/record.json >/dev/null

    # Admission and hardening before anything of the engine exists. Then the volumes, the staged revision, the start.
    admit
    compose up --no-start >"$state/out/compose.txt" 2>&1 || { cat "$state/out/compose.txt" >&2; fail "the workloads could not be created"; }
    # The revision goes into each program's revision volume, as an operator restores one before the first start, and
    # the test keys into the workload's two operator secrets (its own, and its agent's). No key is put into a
    # revision volume. Every later revision is staged by the agent with what Mail sends it.
    for program in postfix dovecot rspamd; do
      case $program in rspamd) secret=rspamd-dkim ;; *) secret=$program-tls ;; esac
      docker run --rm --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
        --security-opt no-new-privileges:true --read-only -v "${id}_$program-revision:/volume" -v "${id}_$secret:/secret" -v "${id}_$program-agent:/agent-secret" \
        -v "$revision:/input:ro" -v "$state/secrets:/keys:ro" -v "$root:/mail:ro" "$python" python -I -B /mail/tests/engine-a/tool.py volume "$program"
    done
    # The queue volume has the free space the profile declares for the largest message (hardening.json, min_free_mib).
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges:true --read-only -v "${id}_postfix-queue:/var/spool/postfix:ro" \
      -v "$root:/mail:ro" "$python" python -I -B /mail/tests/engine-a/tool.py space postfix "$PLAN_MESSAGE_BYTES"
    admit >/dev/null
    compose up -d --no-recreate >"$state/out/compose.txt" 2>&1 || { cat "$state/out/compose.txt" >&2; fail "the workloads did not start"; }
    # No program runs without a lease (E-29), and there is no Mail here: the keeper renews what each agent has in force.
    keep
    ready
    "$0" running

    publish
    docker run -d --name "$peer" --network "$net" --ip "$peer_address" --network-alias peer.test --network-alias mx.peer.test \
      --user "$user" "${confined[@]}" --sysctl net.ipv4.ip_unprivileged_port_start=25 --tmpfs /tmp:size=16m \
      -v "$here:/harness:ro" -v "$state/peer:/peer" -v "$state/secrets/peer:/tls:ro" \
      "$python" python -I -B /harness/peer.py /peer "$resolver" "$PLAN_SMTP_PORT" /tls/cert.pem /tls/key.pem /tls/peer-test-2026.key peer-test-2026 >/dev/null
    cat >"$state/target.env" <<EOF
TARGET_NAME=engine-a
TARGET_NETWORK=$net
TARGET_SMTP_HOST=postfix
TARGET_SMTP_PORT=$PLAN_SMTP_PORT
TARGET_SUBMISSION_HOST=postfix
TARGET_SUBMISSION_PORT=$PLAN_SUBMISSION_PORT
TARGET_IMAP_HOST=dovecot
TARGET_IMAPS_PORT=$PLAN_IMAPS_PORT
TARGET_RESOLVER=$resolver
TARGET_DOMAINS=$PLAN_DOMAINS
EOF
    ;;
  ready)
    ready
    ;;
  running)
    # The digests of the running workloads, read from the runtime, against the lock and the run's image record.
    for program in postfix dovecot rspamd; do
      [ "$(docker inspect -f '{{.State.Running}}' "$(workload "$program")")" = true ] || fail "$program is not running"
      echo "$program $(docker inspect -f '{{.Config.Image}} {{.Image}}' "$(workload "$program")")"
    done | helper running /mail /work/record.json
    ;;
  profile)
    # The hardening profile as the runtime reports it for each running workload, against deploy/engine-a/hardening.json.
    mkdir -p "$state/out/profile"
    for program in postfix dovecot rspamd; do
      c=$(workload "$program")
      docker exec "$c" /bin/sh -c 'while read -r line; do echo "$line"; done </proc/1/status' >"$state/out/profile/$program.status"
      docker top "$c" -eo uid,pid,comm >"$state/out/profile/$program.processes"
    done
    docker inspect "$(workload postfix)" "$(workload dovecot)" "$(workload rspamd)" | helper profile /mail /work/out/profile
    ;;
  isolation)
    # No container of the run publishes a port or is on another network, the network is internal, and the test
    # resolver was asked for nothing outside its synthetic zones.
    docker network inspect "$net" >"$state/out/network.json"
    # shellcheck disable=SC2046
    docker inspect $(docker ps -q --filter "name=^/$id-") | helper isolation /work/out/network.json /work/dns/queries.log /work/dns/zone.json
    [ -z "$(docker ps --filter "name=^/$id-" --format '{{.Ports}}' | grep -- '->' || true)" ] || fail "a container of the run publishes a port"
    ;;
  down)
    # Only what this run made, by its exact names. Must work after a failed "up".
    if [ -f "$state/generated/compose.yaml" ]; then compose down -v --remove-orphans >/dev/null 2>&1 || true; fi
    docker ps -aq --filter "name=^/$id-" | while read -r c; do docker rm -fv "$c" >/dev/null 2>&1 || true; done
    docker image rm --no-prune "$built_agent:build" >/dev/null 2>&1 || true
    docker volume ls -q --filter "name=^${id}_" | while read -r v; do docker volume rm "$v" >/dev/null 2>&1 || true; done
    docker network rm "$net" >/dev/null 2>&1 || true
    docker network rm "${id}_beyond" >/dev/null 2>&1 || true    # that of beyond.sh
    docker network rm "${id}_outside" >/dev/null 2>&1 || true   # the outside vantage point of reach.sh, if a run was cut off there
    docker image rm --no-prune "$built:build" >/dev/null 2>&1 || true
    ;;
  kill)
    # "agents": only the agents are waited for. Their programs start when the revision in force is renewed, which
    # is Mail's to do in a live case.
    # shellcheck disable=SC2046
    docker kill -s KILL $(containers "${2:-}") >/dev/null
    admit >/dev/null
    starts "$2"
    if [ "${3:-}" = agents ]; then agents; else ready; fi
    publish >/dev/null
    ;;
  kill-staging)
    # As "kill PART agents", at a moment in which the agent holds a revision that it has not staged yet: its volume
    # holds the unfinished directory, which the agent renames or takes away before it answers. The store needs a tenth
    # of a second for one, less than "docker kill" takes to arrive, so a helper beside the workload watches the volume and
    # signals the agent itself. It says when it watches (out/live/armed-PART), and the staging begins after that.
    c=$(containers "${2:-}"); before=$(docker inspect -f '{{.State.StartedAt}}' "$c")
    program=${2/transport/postfix}; program=${program/store/dovecot}; program=${program/filter/rspamd}
    docker run --rm --name "$id-strike" --network none --pid host --cap-drop ALL --cap-add KILL --security-opt no-new-privileges:true --read-only -v "${id}_$program-revision:/volume:ro" \
      "$python" python -I -c '
import os, pathlib, signal, sys, time
pid = int(sys.argv[1])
if pathlib.Path("/proc/%d/comm" % pid).read_text().strip() != "fp-mail-engine-": sys.exit("FAIL process %d is no agent" % pid)
print("armed", flush=True)
end = time.monotonic() + 30
while time.monotonic() < end:
    found = [name for name in os.listdir("/volume/revisions") if name.startswith(".incoming-")]
    if found:
        os.kill(pid, signal.SIGKILL)
        print("killed while %s was written or checked" % found[0], flush=True)
        sys.exit(0)
sys.exit("FAIL nothing was staged")' "$(docker inspect -f '{{.State.Pid}}' "$c")" | while read -r line; do
        echo "$line"
        [ "$line" != armed ] || : >"$state/out/live/armed-$2"
      done
    # The runtime starts the workload again by itself: this kill was not asked of it, and the definition says so.
    for _ in $(seq 300); do
      [ "$(docker inspect -f '{{.State.Running}} {{.State.StartedAt}}' "$c")" = "true $before" ] || [ "$(docker inspect -f '{{.State.Running}}' "$c")" != true ] || break
      sleep 0.2
    done
    [ "$(docker inspect -f '{{.State.Running}}' "$c")" = true ] && [ "$(docker inspect -f '{{.State.StartedAt}}' "$c")" != "$before" ] || fail "the workload did not start again after its agent was killed"
    agents
    publish >/dev/null
    ;;
  replace-revisions)
    # One workload is ended and started again with an empty revision volume, as when its configuration volume is
    # replaced (PRD 0093, piece 8c-20). Its other volumes (the mailboxes, the queue) and its secrets are not touched.
    # Only the agent is waited for: its program starts when Mail has put a revision in force there again.
    case ${2:-} in transport) program=postfix ;; store) program=dovecot ;; filter) program=rspamd ;; *) fail "replace-revisions transport|store|filter" ;; esac
    c=$(containers "$2")
    docker kill -s KILL "$c" >/dev/null
    # The revisions that are lost with the volume, for "staged": each was read whole from the three volumes before.
    docker run --rm --network none --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true --read-only -v "${id}_$program-revision:/volume:ro" \
      "$python" python -I -c 'import pathlib; print("\n".join(sorted(p.name for p in pathlib.Path("/volume/revisions").iterdir() if not p.name.startswith("."))))' >>"$state/lost-$program.txt"
    docker run --rm --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
      --security-opt no-new-privileges:true --read-only -v "${id}_$program-revision:/volume" -v "$root:/mail:ro" \
      "$python" python -I -B /mail/tests/engine-a/tool.py empty "$program"
    admit >/dev/null
    docker start "$c" >/dev/null
    agents
    publish >/dev/null
    ;;
  backup)
    # What an operator backs up, as one set (PRD 0093, E-22): the queue volume, the mailbox volume and Mail's database.
    # The workloads are stopped while the volumes are read, so that the set is of one moment. They start again after it.
    # The transport first and by itself, in the order of the operator's guide (deploy/engine-a/README.md, "Taking a
    # backup"): a delivery that is under way is finished by both sides, and is not in the queue and in a mailbox.
    stopping=$(date +%s)
    docker stop "$(containers transport)" >/dev/null
    docker logs --since "$stopping" "$(containers transport)" >"$state/transport-stopped.log" 2>&1
    # The agent's own word: the transport's "terminating on signal 15" is there at the end of a lease as well.
    grep 'postfix ended in order, no delivery was cut off' "$state/transport-stopped.log" >/dev/null || fail "the transport did not end in order: $(tail -5 "$state/transport-stopped.log")"
    # shellcheck disable=SC2046
    docker stop $(containers store) $(containers filter) >/dev/null
    backup_files "${id}_"
    admit >/dev/null
    starts all
    agents
    publish >/dev/null
    ;;
  restore)
    # The set of "backup" put into an installation that has nothing (E-22): the five volumes that change while the engine
    # runs are emptied, as new ones are, the queue, the mailboxes and the database come from the backup, and the
    # revisions do not: Mail renders them from its tables. The operator secrets are the operator's to keep, and stay.
    # Only the agents are waited for: no program has a revision until Mail puts one in force.
    [ -s "$state/backup/mail.dump" ] || fail "there is no backup to restore"
    "$0" keeper stop
    # shellcheck disable=SC2046
    docker kill -s KILL $(containers all) >/dev/null
    restore_files "${id}_"
    admit >/dev/null
    starts all
    agents
    publish >/dev/null
    ;;
  backup-files)
    # "backup" and "restore" without the workloads, for the K3s leg, whose pods are stopped and started by helm-mail.sh.
    backup_files "${2:?what the names of the volumes begin with}"
    ;;
  restore-files)
    restore_files "${2:?what the names of the volumes begin with}"
    ;;
  database)
    # The PostgreSQL of the live cases by itself. "tls": it also takes TLS, with a certificate of the run for the name
    # db, because the Mail binary connects no other way (the live cases connect without).
    database
    if [ "${2:-}" = tls ]; then
      for file in key cert; do docker exec -i "$database" sh -c "umask 077; cat >/tmp/$file.pem" <"$state/secrets/database/$file.pem"; done
      docker exec "$database" psql -X -q -U postgres -d postgres -v ON_ERROR_STOP=1 -c "ALTER SYSTEM SET ssl_cert_file = '/tmp/cert.pem'" -c "ALTER SYSTEM SET ssl_key_file = '/tmp/key.pem'" \
        -c 'ALTER SYSTEM SET ssl = on' -c 'SELECT pg_reload_conf()' >/dev/null
    fi
    ;;
  keeper)
    case ${2:-} in
      start) keep "${3:-0}" ;;
      stop) docker rm -f "$keeper" >/dev/null 2>&1 || true ;;
      *) fail "keeper start [DELAY] | keeper stop" ;;
    esac
    ;;
  leases)
    # What each agent reports about its program and its lease, asked with Mail's test certificate.
    docker run --rm --network "$net" --user "$user" "${confined[@]}" -v "$here:/harness:ro" -v "$state/secrets:/keys:ro" \
      "$python" python -I -B /harness/keeper.py /keys --report postfix dovecot rspamd
    ;;
  programs)
    # The processes of a workload that are not its agent's: the program and everything it started. None: it takes no work.
    docker top "$(containers "${2:-}")" -eo pid,comm | awk 'NR > 1 && $2 != "fp-mail-engine-" {print $2}' | sort | uniq -c | awk '{printf "%s%s x%s", sep, $2, $1; sep=", "} END {print ""}'
    ;;
  hang | unhang)
    # The agent alone is stopped where it stands (and continued): the first process of the workload, signalled by the
    # runtime. Its program and the watcher of its lease go on.
    case $1 in hang) signal=STOP ;; *) signal=CONT ;; esac
    docker kill -s "$signal" "$(containers "${2:-}")" >/dev/null
    ;;
  partition)
    # The control link is cut with the test network itself: Mail's container, or one workload, leaves the network.
    # When it began and when it was done is written down (out/cuts.txt), for second-copy.py.
    if [ "${2:-}" = mail ]; then docker network disconnect "$net" "$id-mail"; else
      c=$(containers "${2:-}")
      docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$c" >"$state/partition-$2.address"
      began=$(date +%s.%N)
      docker network disconnect "$net" "$c"
      echo "$2 $began $(date +%s.%N)" >>"$state/out/cuts.txt"
    fi
    ;;
  heal)
    if [ "${2:-}" = mail ]; then docker network connect --ip "$mail_address" "$net" "$id-mail"; else
      c=$(containers "${2:-}")
      case $2 in transport) service=postfix ;; store) service=dovecot ;; filter) service=rspamd ;; *) fail "heal transport|store|filter|mail" ;; esac
      docker network connect --ip "$(cat "$state/partition-$2.address")" --alias "$service" "$net" "$c"
      rm -f "$state/partition-$2.address"
    fi
    ;;
  probe)
    # probe start NAME ACCOUNT | probe stop NAME: probe.py beside the engine, writing to out/live/probe-NAME.jsonl.
    # ACCOUNT is a file name in out/live that a case writes (the member whose sign-in is tried).
    name=${3:?a name}
    mkdir -p "$state/out/live"
    case ${2:-} in
      start)
        rm -f "$state/out/live/probe-$name.jsonl" "$state/out/live/probe-$name.stop"
        docker run -d --name "$id-probe-$name" --network "$net" --user "$user" "${confined[@]}" --env-file "$state/target.env" -v "$here:/harness:ro" -v "$state/out/live:/out" \
          "$python" python -I -B /harness/probe.py run "/out/probe-$name.jsonl" "/out/${4:?an account file}" "/out/probe-$name.stop" >/dev/null
        ;;
      stop)
        : >"$state/out/live/probe-$name.stop"
        docker wait "$id-probe-$name" >/dev/null 2>&1 || true
        docker rm -f "$id-probe-$name" >/dev/null 2>&1 || true
        ;;
      *) fail "probe start NAME ACCOUNT | probe stop NAME" ;;
    esac
    ;;
  restart)
    admit >/dev/null
    # shellcheck disable=SC2046
    docker restart -t 10 $(containers "${2:-}") >/dev/null
    ready
    publish >/dev/null
    ;;
  stop)
    # A part is taken away and stays away, for the cases that show what the others do without it.
    # shellcheck disable=SC2046
    docker stop -t 10 $(containers "${2:-}") >/dev/null
    ;;
  start)
    admit >/dev/null
    starts "${2:-}"
    ready
    publish >/dev/null
    ;;
  publish)
    # The resolver's records again, for the transport and the peer of this run or at the addresses given (the pods
    # of tests/engine-a/helm.sh).
    publish "${2:-}" "${3:-}" "${4:-}"
    ;;
  verdict)
    # What the filter decided for the one message whose Message-ID holds this subject, from the filter's own log.
    docker logs "$(workload rspamd)" 2>&1 | helper verdict "${2:?subject}" "${@:3}"
    ;;
  settle)
    # The queue manager is woken itself: "postqueue -f" also wakes the pickup service, which the rendered transport lacks.
    # Until the transport holds no message, for at most 120 seconds. Prints the number of messages still queued.
    for i in $(seq 240); do
      left=$(queue | grep -c . || true)
      [ "$left" = 0 ] && break
      [ $((i % 30)) = 1 ] && { docker exec "$(workload postfix)" postkick -c /revision/current/postfix public qmgr DFA >/dev/null 2>&1 || true; }
      sleep 0.5
    done
    echo "$left"
    [ "$left" = 0 ]
    ;;
  queued)
    queue | grep -c -F "@${2:?domain}\"" || true
    ;;
  relayed)
    # After the open-relay transcript (relay.py, E-18), asked of the transport itself and of the peer: every recipient
    # address of the transcript holds NAME. The transport's log must hold its refusals (or the log shows nothing), no
    # line of a delivery agent for such an address (one would mean a message was queued for it, whatever became of
    # it), its queue no such address, and the synthetic peer no message for one.
    name=${2:?the name in the recipient addresses of the transcript}
    sleep 5   # a message the transport took is handed to a delivery agent at once; its line is in the log by now
    docker logs "$(workload postfix)" >"$state/out/relay-transport.log" 2>&1
    refusals=$(grep -c -E "reject: .* to=<[^>]*$name" "$state/out/relay-transport.log" || true)
    [ "$refusals" -gt 0 ] || fail "the transport's log holds no refusal for an address with $name, so it shows nothing"
    if grep -E "to=<[^>]*$name[^>]*>,.* status=" "$state/out/relay-transport.log" >&2; then fail "the transport handed a message for an address with $name to a delivery agent"; fi
    [ "$(queue | grep -c -F "$name" || true)" = 0 ] || { queue >&2; fail "the transport's queue holds an address with $name"; }
    # Mail for "postmaster" without a domain, which no server may refuse (RFC 5321, 4.5.1): what became of it is asked
    # of the log apart from the SMTP reply, by what the revision says the postmaster is (postmaster.sh): discarded
    # with a line the operator can read when no mailbox is named for it (provisional, PRD 0093 piece 8c-12), or
    # handed to the store once when it is a mailbox. Then the queue holds nothing of the message.
    became=$(bash "$here/postmaster.sh" "$state/out/relay-transport.log" "$state/out/relay.txt" "$revision") || exit 1
    taken=$(sed -n 's/^POSTMASTER \([0-9A-Za-z][0-9A-Za-z]*\) .*/\1/p' "$state/out/relay.txt" 2>/dev/null | head -1)
    [ -z "$taken" ] || [ "$(queue | grep -c -F "$taken" || true)" = 0 ] || fail "the transport's queue holds the transcript's message for postmaster ($taken)"
    if grep -rlF "$name" "$state/peer/received" >&2; then fail "the synthetic peer received a message for an address with $name"; fi
    echo "PASS after the open-relay transcript the transport's own log holds $refusals refusals for the transcript's recipient addresses and not one line of a delivery agent for any of them; its queue holds none, and the synthetic peer received nothing for one${taken:+; the message for postmaster without a domain ($taken) was $became by the transport as the revision says, with one line in its log, left the queue, and was handed to no other program} (E-18)"
    ;;
  disable | revoke)
    # Ending a mailbox's access is a revision without it and then the agent's direct step, and both are Mail's: the
    # adapter does them (src/engine/a, shown by the live cases of "mail"). The harness may not write a revision, and
    # the revision it restored at "up" was not made from Mail's tables, so it has nothing to change here.
    echo "FAIL $1 is done by Mail through its adapter (harness.sh mail); the harness writes no revision" >&2
    exit 3
    ;;
  control)
    # The agents' control link, asked without Mail's code: who gets an answer, and that nothing outside the verbs does.
    docker run --rm --network "$net" --user "$user" "${confined[@]}" -v "$here:/harness:ro" -v "$state/secrets:/keys:ro" \
      "$python" python -I -B /harness/control.py /keys postfix dovecot rspamd
    # With every place of an agent taken by slow peers nobody renews its lease, and its program stops, as it must.
    # The keeper renews again once the places are free.
    ready
    ;;
  mail | move)
    # "move": cases that move a domain between this installation and a second one (ENGINE_A_SECOND_ID and
    # ENGINE_A_SECOND_STATE, started with ENGINE_A_NETWORK=198.51.100). The container of the cases is on both test
    # networks, which stay apart from each other: no workload of the one reaches the other. The keepers of both stop.
    # Live cases of Mail's own code (src/engine/a/live.rs) against the running engine: the unit-test binary of the Dockerfile's stage engine-a-live,
    # in one container on the test network at the address the resolver lists as a sender of the peer, with the
    # run's binding (operator configuration: names, authorities, Mail's certificate) and a PostgreSQL of the run.
    # ENGINE_A_MAIL_IMAGE is that stage's image. Arguments: the test names, then NAME=value for the tests.
    image=${ENGINE_A_MAIL_IMAGE:?the runner builds the stage engine-a-live of the Dockerfile and names it here}
    database
    names=() settings=()
    for argument in "${@:2}"; do
      case $argument in *=*) settings+=(-e "$argument") ;; *) names+=("$argument") ;; esac
    done
    mkdir -p "$state/out/live"
    # Mail renews the leases itself in a live case. The keeper stands in for it again afterwards, and the engine is
    # waited for, whatever the case left.
    "$0" keeper stop
    code=0 binding=binding second=()
    if [ "$1" = move ]; then
      second_id=${ENGINE_A_SECOND_ID:?the second installation} second_state=${ENGINE_A_SECOND_STATE:?the state of the second installation}
      [[ $second_id =~ ^mail-engine-a-test-[a-z0-9]+$ ]] && [ "$second_id" != "$id" ] || fail "the second installation needs a name of its own"
      other() { env ENGINE_A_ID="$second_id" ENGINE_A_STATE="$second_state" ENGINE_A_NETWORK=198.51.100 bash "$0" "$@"; }
      other keeper stop
      binding=binding-by-container
      second=(-v "$second_state/secrets/$binding:/second:ro" -v "$second_state/peer:/second-peer:ro" -e FP_ENGINE_A_SECOND_BINDING=/second -e FP_ENGINE_A_SECOND_PEER=/second-peer)
    fi
    docker create --name "$id-mail" --network "$net" --ip "$mail_address" --user "$user" --cap-drop ALL --security-opt no-new-privileges:true "${second[@]}" \
      --read-only --tmpfs /tmp:size=64m -v "$state/secrets/$binding:/binding:ro" -v "$state/peer:/peer:ro" -v "$state/out/live:/out" \
      -e FP_ENGINE_A_BINDING=/binding -e FP_ENGINE_A_PEER=/peer -e FP_ENGINE_A_OUT=/out \
      -e FP_ENGINE_A_DATABASE_URL=postgres://postgres:synthetic-live-database@db/fp_mail "${settings[@]}" \
      "$image" /fp-mail-tests --ignored --exact --test-threads 1 --nocapture "${names[@]}" >/dev/null
    [ "$1" = mail ] || docker network connect --ip 198.51.100.40 "${second_id}_engine" "$id-mail"
    docker start -a "$id-mail" || code=$?
    docker rm -f "$id-mail" >/dev/null 2>&1 || true
    "$0" keeper start
    if [ "$1" = move ]; then other keeper start; [ "$code" != 0 ] || other ready; fi
    [ "$code" = 0 ] || exit "$code"
    ready
    ;;
  staged)
    # Every revision the agents hold, as they staged it, read by the allow-list reader (E-4): the revision each volume
    # has in force and those Mail's adapter was told to keep. Read from the volumes, not from what Mail says it sent.
    # Each is whole in all three volumes, but for one that a volume held when replace-revisions emptied it: the runner
    # calls this once before that, which reads those whole. Nothing else may be missing.
    rm -rf "$state/out/staged"; mkdir -p "$state/out/staged"
    for program in postfix dovecot rspamd; do
      docker run --rm --network none --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add CHOWN --cap-add FOWNER --security-opt no-new-privileges:true --read-only \
        -v "${id}_$program-revision:/volume:ro" -v "$state/out/staged:/out" -e PROGRAM="$program" -e OWNER="$user" "$python" python -I -c '
import os, pathlib, shutil
program, (uid, gid) = os.environ["PROGRAM"], (int(v) for v in os.environ["OWNER"].split(":"))
for found in sorted(pathlib.Path("/volume/revisions").iterdir()):
    if found.name.startswith(".") or not (found / program).is_dir(): continue
    target = pathlib.Path("/out", found.name, program)
    shutil.copytree(found / program, target)
    for path in [target.parent, target] + sorted(target.rglob("*")):
        os.chmod(path, 0o755 if path.is_dir() else 0o644)
        os.chown(path, uid, gid)
'
    done
    rendered=() count=0
    for tree in "$state/out/staged"/*/; do
      name=$(basename "$tree")
      whole=1
      for program in postfix dovecot rspamd; do
        [ -d "$tree/$program" ] && continue
        grep -qxF -- "$name" "$state/lost-$program.txt" 2>/dev/null || fail "the revision $name is not staged in all three volumes: it is missing for $program"
        whole=
      done
      [ -n "$whole" ] || { echo "NOTE the revision $name was lost with a volume that was replaced; it was read whole before that"; continue; }
      rendered+=(--rendered "/work/out/staged/$name"); count=$((count + 1))
    done
    [ "$count" -ge "${2:-1}" ] || fail "the agents hold $count revisions; at least ${2:-1} were expected"
    docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work:ro" "$python" python -I -B /mail/tools/parity/engine_allow_list.py /mail "${rendered[@]}" \
      | grep -E '^(ERROR|FAIL|PASS)' || fail "the allow-list reader refused a staged revision"
    echo "PASS $count revisions that the agents staged, read from the three revision volumes, set and name only identifiers on the allow-list (E-4)"
    ;;
  leaks)
    # E-6, the log lines: every line the three workloads (the agent and its program) and Mail's live cases wrote since
    # the run began, searched for the credentials, the hashes and the private keys of the run.
    rm -rf "$state/out/logs"; mkdir -p "$state/out/logs"
    for program in postfix dovecot rspamd; do docker logs "$(workload "$program")" >"$state/out/logs/$program.log" 2>&1; done
    for file in "$state/out"/live-*.txt; do [ -s "$file" ] && cp "$file" "$state/out/logs/"; done
    cp "${ENGINE_A_ACCOUNTS:?the accounts file of the run}" "$state/accounts-searched.txt"
    helper leaks /work/out/logs /work/accounts-searched.txt /work/secrets
    ;;
  logs)
    for c in "$(workload postfix)" "$(workload dovecot)" "$(workload rspamd)" "$id-agent-1" "$keeper" "$peer" "$dns" "$registry"; do
      echo "--- $c"; docker logs --tail "${2:-60}" "$c" 2>&1 || true
    done
    ;;
  *) echo "usage: harness.sh up|down|running|profile|isolation|control|mail TEST...|staged [AT_LEAST]|kill PART|restart PART|stop PART|start PART|settle|queued DOMAIN|relayed NAME|verdict SUBJECT|disable ADDRESS|revoke ADDRESS|leaks|logs [LINES]" >&2; exit 2 ;;
esac
