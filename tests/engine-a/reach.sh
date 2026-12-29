#!/usr/bin/env bash
# The reachability test of PRD 0093 E-20 for the Engine A harness: no mail port of the run is reachable from outside
# its private network. Test code only; reach.py has the probe and says what a mail port is.
#
#   reach.sh baseline   before anything of the run exists: which mail ports already answer at the host's own
#                       addresses (another program of the machine). Nothing can be shown for those, and it is said.
#   reach.sh compose    on a harness that is up: the default Compose file and the run's own definition publish
#                       nothing; then every address of the run and every address of the host is asked on every
#                       mail port from a container on a network of its own, outside the run's, and from the host's
#                       network namespace
#   reach.sh k3s        on the Helm leg (helm.sh): the node's address the same way, with the whole node port range
#                       from the host
#
# Two vantage points, both the pinned Python image without any privilege: a container on a new Docker network that
# is not the run's (what any other container of the machine sees), and a container in the host's network namespace
# (what a program on the host, and through the host's addresses the network around it, sees). Neither listens on
# anything but a loopback port of its own for an instant, the probe's control. Nothing leaves the machine: only
# addresses of the run and of the host are asked. IPv4 only. Linux AMD64 only.
#
# Not shown by this, and said by it: the host itself reaches the containers' own addresses on a Docker network (a
# process on the host stands on every bridge); and on K3s the pods' and Services' addresses are not asked from
# outside the node, to which nothing outside has a route.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
id=${ENGINE_A_ID:?the runner sets ENGINE_A_ID}
state=${ENGINE_A_STATE:?the runner sets ENGINE_A_STATE}
[[ $id =~ ^mail-engine-a-test-[a-z0-9]+$ ]] || { echo "FAIL the harness only manages names that begin with mail-engine-a-test-" >&2; exit 2; }
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
mode=${1:-}
outside=${id}_outside node=$id-k3s mail_address=192.0.2.40 node_address=192.0.2.60
user="$(id -u):$(id -g)"
confined=(--cap-drop ALL --security-opt no-new-privileges:true --read-only)
out=$state/out/reach
mkdir -p "$out"
fail() { echo "FAIL $*" >&2; exit 1; }
tool() { docker run --rm -i --network none --user "$user" "${confined[@]}" -v "$root:/mail:ro" -v "$state:/work" "$python" python -I -B /mail/tests/engine-a/reach.py "$@"; }
from_host() { docker run --rm -i --network host --user "$user" "${confined[@]}" -v "$here:/harness:ro" "$python" python -I -B /harness/reach.py probe; }
from_outside() { docker run --rm -i --name "$id-reach-outside" --network "$outside" --user "$user" "${confined[@]}" -v "$here:/harness:ro" "$python" python -I -B /harness/reach.py probe; }
cleanup() {
  code=$?
  docker rm -f "$id-reach-outside" >/dev/null 2>&1 || true
  docker network rm "$outside" >/dev/null 2>&1 || true
  exit "$code"
}
trap cleanup EXIT

# The host's own addresses, as the host's network namespace has them now.
echo '{"targets": []}' | from_host >"$out/addresses.json"
smtp='' submission='' imaps=''
if [ -f "$state/plan.env" ]; then
  # shellcheck disable=SC1091
  . "$state/plan.env"
  smtp=$PLAN_SMTP_PORT submission=$PLAN_SUBMISSION_PORT imaps=$PLAN_IMAPS_PORT
fi

case $mode in
  baseline)
    tool plan baseline /work/out/reach
    from_host <"$out/ask-host.json" >"$out/host.json"
    tool judge baseline /work/out/reach
    exit 0
    ;;
  compose)
    # What is shipped and what this run started, as written: no published port, no host network, internal networks.
    definitions=(/mail/deploy/engine-a/compose.yaml)
    [ ! -f "$state/compose.json" ] || definitions+=(/work/compose.json)
    tool static "${definitions[@]}"
    containers=$(docker ps -q --filter "name=^/$id-")
    [ -n "$containers" ] || fail "no container of the run is running, so a reachability test would show nothing"
    # shellcheck disable=SC2086
    docker inspect $containers >"$out/inspect.json"
    tool plan compose /work/out/reach "$mail_address" "$smtp" "$submission" "$imaps"
    ;;
  k3s)
    [ "$(docker inspect -f '{{.State.Running}}' "$node" 2>/dev/null)" = true ] || fail "the K3s node of the run is not running"
    # Every port the cluster itself would open on the node: a node port of a Service, a host port of a pod.
    declared=$(docker exec "$node" kubectl get services,pods -A -o jsonpath='{range .items[*]}{.spec.ports[*].nodePort}{" "}{.spec.containers[*].ports[*].hostPort}{" "}{end}')
    # shellcheck disable=SC2086
    tool plan k3s /work/out/reach "$node_address" "$smtp" "$submission" "$imaps" $declared
    ;;
  *) echo "usage: reach.sh baseline | compose | k3s" >&2; exit 2 ;;
esac

# A network of its own for the vantage point outside the run: an ordinary Docker network, as any other project of
# the machine has one. It is removed again with its one container.
docker network rm "$outside" >/dev/null 2>&1 || true
docker network create "$outside" >/dev/null || fail "the network of the outside vantage point could not be made"
from_outside <"$out/ask-outside.json" >"$out/outside.json"
from_host <"$out/ask-host.json" >"$out/host.json"
tool judge "$mode" /work/out/reach
