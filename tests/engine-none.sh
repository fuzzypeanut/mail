#!/usr/bin/env bash
# PRD 0093 E-1: with no engine selected (the default), Mail starts no engine workload and opens no mail listener.
#   bash tests/engine-none.sh check PROJECT NETWORK MAIL_IMAGE
#       Run by tests/run.sh right after it starts Mail, on the disposable Compose project of the service and browser
#       suites. Lists the workloads on the project's network and the listeners of the Mail workload, and fails on
#       anything but the fixture's own containers and Mail's HTTPS port. Then checks the selection itself: an
#       explicit "none" is the same as no file, and anything else stops Mail before it connects to anything, except
#       Engine A with the operator's binding, which is taken and contacts nothing at the start.
#   bash tests/engine-none.sh self-test
#       Shows that the check can fail: a workload that listens on a mail port and an unexpected workload are both
#       caught. Needs no platform checkout.
# Everything runs in pinned containers. It stops and removes only containers it started itself.
set -euo pipefail
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# SMTP, submission, IMAP, POP3, ManageSieve, LMTP and the Rspamd workers: none may listen or answer.
mail_ports="24 25 110 143 465 587 993 995 4190 11332 11333 11334"

# listeners CONTAINER: the TCP ports the workload listens on, read from its network namespace. Docker's own resolver at
# 127.0.0.11 is not the workload's.
listeners() {
    docker run --rm --network "container:$1" "$python" python -I -B -c '
import socket, struct
ports = set()
for name, size in (("/proc/net/tcp", 8), ("/proc/net/tcp6", 32)):
    for line in open(name).read().splitlines()[1:]:
        fields = line.split()
        address, port = fields[1].rsplit(":", 1)
        if fields[3] != "0A": continue
        if size == 8 and socket.inet_ntoa(struct.pack("<I", int(address, 16))) == "127.0.0.11": continue
        ports.add(int(port, 16))
print(" ".join(str(port) for port in sorted(ports)))'
}
# workloads NETWORK: the name of every container on the network, sorted.
workloads() { docker ps --filter "network=$1" --format '{{.Names}}' | sort | tr '\n' ' ' | sed 's/ $//'; }
# answers NETWORK HOST PORT...: the ports of HOST that accept a connection from inside the network.
answers() {
    local network=$1
    shift
    docker run --rm --network "$network" "$python" python -I -B -c '
import socket, sys
host, open_ports = sys.argv[1], []
for port in map(int, sys.argv[2:]):
    try:
        socket.create_connection((host, port), timeout=3).close()
        open_ports.append(port)
    except OSError:
        pass
print(" ".join(map(str, open_ports)))' "$@"
}
fail() { echo "FAIL $*"; return 1; }

# check_listeners CONTAINER: only Mail's HTTPS port, and nothing published.
check_listeners() {
    local found
    found=$(listeners "$1")
    [ "$found" = 8080 ] || fail "PRD 0093 E-1: $1 listens on [$found], expected only 8080" || return 1
    [ "$(docker inspect -f '{{len .NetworkSettings.Ports}} {{len .HostConfig.PortBindings}} {{.HostConfig.PublishAllPorts}}' "$1")" = '0 0 false' ] \
        || fail "PRD 0093 E-1: $1 publishes a port" || return 1
}
# check_workloads NETWORK EXPECTED: exactly the expected containers.
check_workloads() {
    local found
    found=$(workloads "$1")
    [ "$found" = "$2" ] || fail "PRD 0093 E-1: the workloads on $1 are [$found], expected [$2]" || return 1
}

case ${1:-} in
check)
    project=${2:?PROJECT} network=${3:?NETWORK} mail=${4:?MAIL_IMAGE}
    for _ in $(seq 60); do [ "$(listeners "$project-mail")" = "" ] || break; sleep 1; done
    # Give anything Mail would start at its start the time to appear.
    sleep 3
    expected=$(printf '%s\n' "$project-authorization" "$project-identity" "$project-mail" "$project-postgres-1" "$project-relay" "$project-server" | sort | tr '\n' ' ' | sed 's/ $//')
    check_workloads "$network" "$expected"
    echo "PASS PRD 0093 E-1 (Compose): no engine workload. The workloads are the fixture's own and Mail: $expected"
    check_listeners "$project-mail"
    [ "$(docker top "$project-mail" -o pid,comm | awk 'NR > 1 {print $2}' | sort | tr '\n' ' ')" = 'fp-mail ' ] || fail "PRD 0093 E-1: the Mail workload runs another program than fp-mail"
    [ "$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "$project-mail" | tr ' ' '\n' | grep -c '^/run/fp/application/engine' || true)" = 0 ] \
        || fail 'PRD 0093 E-1: the default deployment delivers an engine selection'
    # shellcheck disable=SC2086
    [ "$(answers "$network" client 8080 $mail_ports)" = 8080 ] || fail 'PRD 0093 E-1: Mail answers on a mail port, or not on 8080'
    echo "PASS PRD 0093 E-1 (Compose): Mail listens on 8080 only, publishes no port, runs fp-mail only and answers on none of the mail ports ($mail_ports)"
    # The selection: no file and an explicit "none" start the same Mail; anything else stops it at once, before it reads
    # its workload bundle or connects to anything (there is no network here).
    work=$(mktemp -d "${TMPDIR:-/tmp}/fp-mail-engine.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    chmod 0755 "$work"
    started() {
        printf '%s' "$1" >"$work/selection.json"; chmod 0644 "$work/selection.json"
        docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
            -v "$work/selection.json:/run/fp/application/engine/mail-engine.json:ro" "$mail" 2>&1 || true
    }
    absent=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$mail" 2>&1 || true)
    { [ -n "$absent" ] && ! grep -q 'mail engine' <<<"$absent"; } || fail "PRD 0093 E-1: Mail without a selection stopped on the selection: $absent"
    [ "$(started '{"version":1,"engine":"none"}')" = "$absent" ] || fail 'PRD 0093 E-1: an explicit "none" starts Mail differently from no selection'
    for selection in '{"version":1,"engine":"engine-a"}' '{"version":1,"engine":"test-double"}' '{"version":2,"engine":"none"}' \
        '{"version":1,"engine":"none","listen":25}' 'none'; do
        grep -q 'mail engine' <<<"$(started "$selection")" || fail "PRD 0093 E-1: Mail did not stop on the selection $selection"
    done
    echo 'PASS PRD 0093 E-1: an explicit "none" is the same as no selection; Engine A without the binding, the test double, an unknown version, an unknown field and text that is not a selection each stop Mail before it reads its bundle'
    # Engine A selected with the operator's binding (PRD 0093, order step 8, 8c): the selection is taken, and at its
    # start Mail contacts nothing of the engine (there is no network here), so it gets exactly as far as without a
    # selection. A binding that is not whole stops Mail like a selection it does not understand. Synthetic names and
    # a test key made here and removed with the directory. An engine itself is started only by tests/engine-a.sh.
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$work:/out" "$python" sh -ec '
        mkdir /out/binding && cd /out/binding
        openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=synthetic test authority" -addext basicConstraints=critical,CA:TRUE -keyout ca-key.pem -out agent-ca.pem 2>/dev/null
        openssl req -new -newkey rsa:2048 -nodes -subj /CN=mail.control.mail-engine-a.internal -keyout client-key.pem -out request.pem 2>/dev/null
        printf "subjectAltName=DNS:mail.control.mail-engine-a.internal\n" >extensions
        openssl x509 -req -in request.pem -CA agent-ca.pem -CAkey ca-key.pem -CAcreateserial -days 1 -extfile extensions -out client-cert.pem 2>/dev/null
        cp agent-ca.pem engine-ca.pem
        rm -f ca-key.pem request.pem extensions ./*.srl
        printf %s "{\"version\":1,\"hostname\":\"mail.example.test\",\"transport\":\"postfix\",\"store\":\"dovecot\",\"filter\":\"rspamd\",\"resolver\":\"192.0.2.53\"}" >binding.json
        chmod 0644 ./*; chmod 0755 .'
    bound() {
        printf '%s' '{"version":1,"engine":"engine-a"}' >"$work/selection.json"
        docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
            -v "$work/selection.json:/run/fp/application/engine/mail-engine.json:ro" -v "$work/binding:/run/fp/application/engine/engine-a:ro" "$mail" 2>&1 || true
    }
    [ "$(bound)" = "$absent" ] || fail "PRD 0093 E-1: with Engine A selected and bound, Mail starts differently from no selection: $(bound)"
    cp "$work/binding/binding.json" "$work/binding.json"
    printf %s '{"version":1,"hostname":"mail.example.test","transport":"postfix","store":"dovecot","filter":"rspamd","resolver":"192.0.2.53","command":"id"}' >"$work/binding/binding.json"
    grep -q 'mail engine' <<<"$(bound)" || fail 'PRD 0093: Mail took a binding with a field it does not know'
    printf %s '{"version":1,"hostname":"mail.example.test","transport":"postfix; id","store":"dovecot","filter":"rspamd","resolver":"192.0.2.53"}' >"$work/binding/binding.json"
    grep -q 'mail engine' <<<"$(bound)" || fail 'PRD 0093: Mail took a binding with a workload name that is not a host name'
    cp "$work/binding.json" "$work/binding/binding.json"
    rm "$work/binding/client-key.pem"
    grep -q 'mail engine' <<<"$(bound)" || fail 'PRD 0093: Mail took a binding without its own key'
    echo 'PASS PRD 0093 (8c): with Engine A selected and the operator binding present, Mail takes the selection and, with no network, gets exactly as far as with no selection: nothing of the engine is contacted at the start. A binding with an unknown field, a workload name that is not a host name, or no key stops Mail.'
    ;;
self-test)
    name="fp-mail-engine-none-$$"
    cleanup() { docker rm -f "$name-mail" "$name-quiet" "$name-postfix" >/dev/null 2>&1 || true; docker network rm "$name" >/dev/null 2>&1 || true; }
    trap cleanup EXIT
    docker network create --internal "$name" >/dev/null
    serve='import socket, sys, time
held = [socket.create_server(("0.0.0.0", int(port))) for port in sys.argv[1:]]
time.sleep(600)'
    docker run -d --name "$name-quiet" --network "$name" "$python" python -I -B -c "$serve" 8080 >/dev/null
    docker run -d --name "$name-mail" --network "$name" --network-alias client "$python" python -I -B -c "$serve" 8080 25 >/dev/null
    for _ in $(seq 30); do [ "$(listeners "$name-mail")" = "25 8080" ] && break; sleep 1; done
    check_listeners "$name-quiet" || { echo 'FAIL the listener check refused a workload that listens on 8080 only'; exit 1; }
    if check_listeners "$name-mail" >/dev/null; then echo 'FAIL the listener check missed a workload that listens on port 25'; exit 1; fi
    # shellcheck disable=SC2086
    [ "$(answers "$name" client 8080 $mail_ports)" = '8080 25' ] || { echo 'FAIL the reachability check missed an answer on port 25'; exit 1; }
    check_workloads "$name" "$name-mail $name-quiet" || { echo 'FAIL the workload check refused the expected workloads'; exit 1; }
    docker run -d --name "$name-postfix" --network "$name" "$python" python -I -B -c "$serve" 2525 >/dev/null
    if check_workloads "$name" "$name-mail $name-quiet" >/dev/null; then echo 'FAIL the workload check missed an unexpected workload'; exit 1; fi
    echo 'PASS PRD 0093 E-1 self-test: a listener on a mail port, an answer on a mail port and an unexpected workload are each caught, and a workload that listens on 8080 only passes'
    ;;
*) echo 'usage: bash tests/engine-none.sh check PROJECT NETWORK MAIL_IMAGE | self-test' >&2; exit 2 ;;
esac
