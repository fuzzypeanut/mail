#!/usr/bin/env bash
# A listener outside the test network, for the test that nothing leaves it (review of pull request 42). Test code only.
#
#   beyond.sh start   a listener in the host's network namespace, at the address of an ordinary bridge network of this
#                     run and at no other; prints ADDRESS:PORT when a container on that network reached it
#   beyond.sh stop    the container reaches it still, so that it was there all the time; then both are removed
#
# A container on an ordinary Docker network has a route to the host and so to this address; the test network is
# internal and gives none. Without the control a connection that fails would show nothing. No port is published.
set -euo pipefail
id=${ENGINE_A_ID:?the runner sets ENGINE_A_ID}
[[ $id =~ ^mail-engine-a-test-[a-z0-9]+$ ]] || { echo "FAIL the harness only manages names that begin with mail-engine-a-test-" >&2; exit 2; }
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
net=${id}_beyond listener=$id-beyond
confined=(--user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges:true --read-only)
remove() { docker rm -f "$listener" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
fail() { echo "FAIL $*" >&2; remove; exit 1; }
target() { docker logs "$listener" 2>/dev/null | grep -Eo '^[0-9.]+:[0-9]+$'; }
control() { # an ordinary container reaches the listener, and hears that it is this one
  docker run --rm --network "$net" "${confined[@]}" "$python" python -I -c 'import socket, sys
host, port = sys.argv[1].split(":")
with socket.create_connection((host, int(port)), timeout=5) as s: sys.exit(0 if s.recv(100).decode() == sys.argv[2] else 1)' "$1" "$id"
}
case ${1:-} in
  start)
    remove
    docker network create "$net" >/dev/null
    address=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$net")
    [[ $address =~ ^[0-9.]+$ ]] || fail "the network outside the test network has no address on the host"
    docker run -d --name "$listener" --network host "${confined[@]}" "$python" python -I -u -c 'import socket, sys
s = socket.create_server((sys.argv[1], 0))
print("%s:%d" % s.getsockname())
while True:
    c, _ = s.accept()
    try: c.sendall(sys.argv[2].encode())
    except OSError: pass
    c.close()' "$address" "$id" >/dev/null
    for _ in $(seq 60); do target >/dev/null && break; sleep 0.5; done
    at=$(target) || fail "the listener outside the test network did not start"
    control "$at" || fail "a container on an ordinary network does not reach the listener, so a refusal from the test network would show nothing"
    echo "$at" ;;
  stop)
    control "$(target)" || fail "the listener outside the test network was not there to the end, so what was refused shows nothing"
    remove ;;
  *) echo "usage: beyond.sh start|stop" >&2; exit 2 ;;
esac
