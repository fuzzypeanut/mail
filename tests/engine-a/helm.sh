#!/usr/bin/env bash
# The Helm leg of the Engine A harness (PRD 0093 E-23: "on Compose and on Helm"). Run by tests/engine-a.sh --helm on
# a harness that is up: it uses the run's test network, its registry with the built Postfix image, its image record,
# its staged revision, its synthetic peer and its test resolver, and installs the generated chart on a disposable K3s
# node that is on that network only.
#
#   1. Admission and the hardening check on what "helm template" prints, before a node exists.
#   2. The three pods start under the chart's security settings, and the runtime's image digests are those of the
#      lock and the run's image record.
#   3. With the shipped chart alone: the workloads reach each other on the links of the profile and on nothing
#      else, nothing outside them reaches them, and they reach nothing outside themselves, a resolver included.
#   3a. Before any of that: with the shipped chart alone no program of the engine runs at all, because a program runs
#      only under a lease (E-29) and the chart opens no route to the agents. The one test-only opening of the control
#      port (k3s-test-control-policy.yaml) is added for the keeper of the leases, in the client's pod, and stays.
#   4. The test-only openings of k3s-test-policy.yaml are added: for the synthetic peer, the test resolver and the
#      smoke client, each by its one pod or address and its one port. They are test code and no part of the chart.
#   5. The smoke cases of smoke.py, the same file that runs on Compose, with the filter's verdicts, the filter
#      taken away, the resolver taken away, and all three pods killed at once (E-23). The recorded hardening profile
#      against the pods as the cluster admitted them and as the node runs them (tool.py profile-k3s).
#   6. The agents' control link and the lease (control.py, the keeper). Then revisions over that link without Mail's
#      code (revise.py): one that the store's checker refuses, and six changes of revision with each agent in turn
#      stopped where it stands and killed (E-7, E-29, at the level of the control link; piece 8c-17).
#   7. Mail's own code in a pod of the test-only namespace (helm-mail.sh): the live cases of an interrupted revision
#      (E-7), of a setting probed every 200 ms (E-8), and of a backup and its restore (E-22).
#
# How the workloads find each other is the chart's: a fixed cluster address for the store and for the filter, and a
# host alias for each in the transport's pod. No name of the engine is looked up anywhere, and the chart opens no
# name lookup. A second synthetic peer and the smoke client run as pods of a test-only namespace
# (k3s-test-pods.yaml), because nothing outside a cluster reaches a pod without a published port, and none is
# published. They run the same peer.py and smoke.py as on Compose, from this directory. The test resolver stays the
# run's one, a container on the test network, which pods reach through the node; for this leg it names the
# transport's pod and the peer's pod.
#
# The node cannot reach any registry outside the test network. Postfix is pulled, by digest, from the registry inside
# it. The two published images and the node's own sandbox image are copied in from the Docker engine, which holds
# them by the digests of the lock; containerd checks each against its digest.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
id=${ENGINE_A_ID:?the runner sets ENGINE_A_ID}
state=${ENGINE_A_STATE:?the runner sets ENGINE_A_STATE}
[[ $id =~ ^mail-engine-a-test-[a-z0-9]+$ ]] || { echo "FAIL the harness only manages names that begin with mail-engine-a-test-" >&2; exit 2; }
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
helm_image=alpine/helm@sha256:a3b9d617c0c30a6c488cebb429c4ba83995a26dc2184599af5fd408a361b2e67
# ENGINE_A_K3S_KUBELET, if set, is one more argument for the node's kubelet. It is for a development host whose disk
# is nearly full: with less than 5% free the kubelet reports DiskPressure a few seconds after it starts and lets no
# pod be scheduled, so the chart is "not installed" with all pods Pending. There,
#   ENGINE_A_K3S_KUBELET='eviction-hard=nodefs.available<1%,imagefs.available<1%' bash tests/engine-a.sh --helm
# CI does not set it.
# The K3s image that tests/signed/k3s.sh uses, and the sandbox image that K3s version names.
k3s_image=rancher/k3s@sha256:2074403abe1bded11ef3dde09d457e13be8e0b64c218b1c4f8269b4565cfbc65
pause=docker.io/rancher/mirrored-pause@sha256:74c4244427b7312c5b901fe0f67cbc53683d06f4f24c6faee65d4182bf0fa893
net=${id}_engine node=$id-k3s registry=$id-registry
node_address=192.0.2.60 compose_peer=192.0.2.25
tests=mail-engine-a-test   # the namespace of the test-only pods
tool_image=docker.io/library/$id-test-tool:1   # the pinned Python image, as the node holds it for those pods
# The chart's values: two free addresses of this node's Service range (K3s: 10.43.0.0/16), and the resolver the
# revision names, which is the test resolver.
store_address=10.43.24.24 filter_address=10.43.113.32
namespace=mail-engine-a
user="$(id -u):$(id -g)"
revision=$(cd "${ENGINE_A_REVISION:?the runner sets ENGINE_A_REVISION}" && pwd)
accounts=${ENGINE_A_ACCOUNTS:?the runner sets ENGINE_A_ACCOUNTS}
senders=${ENGINE_A_SENDERS:?the runner sets ENGINE_A_SENDERS}
fail() { echo "FAIL $*" >&2; exit 1; }
tool() { docker run --rm -i --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work:ro" "$python" python -I -B "/mail/tools/engine/$1" "${@:2}"; }
helper() { docker run --rm -i --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work" "$python" python -I -B /mail/tests/engine-a/tool.py "$@"; }
kube() { docker exec -i "$node" kubectl "$@"; }
log="$state/out/helm.txt"
note() { echo "$*" | tee -a "$log"; }
mkdir -p "$state/out" "$state/k3s" "$state/k3s-run/peer" "$state/k3s-run/out" "$state/k3s-run/tls"
: >"$log"
# shellcheck disable=SC1091
. "$state/plan.env"
values=(--set engine=a --set "addresses.dovecot=$store_address" --set "addresses.rspamd=$filter_address" --set "resolver=$PLAN_RESOLVER")
node_runs() { [ "$(docker inspect -f '{{.State.Running}}' "$node" 2>/dev/null)" = true ]; }
host_state() { # the memory and the disk the host has left, on one line; a failure to read either is not one of the leg
  local memory disk
  memory=$(awk '/^MemAvailable:/ {printf "%d MiB of memory available", $2 / 1024}' /proc/meminfo 2>/dev/null || true)
  disk=$(df -Pm / "$(docker info -f '{{.DockerRootDir}}' 2>/dev/null)" 2>/dev/null | awk 'NR > 1 && !seen[$6]++ {printf "%s%d MiB free on %s", sep, $4, $6; sep = ", "}' || true)
  echo "${memory:-memory not read}; ${disk:-disk not read}"
}
node_report() { # what the node's container says of itself. The node is removed at the end of the leg, and its log with it.
  echo "--- the K3s node's container: $(docker inspect -f 'status={{.State.Status}} exit={{.State.ExitCode}} oom-killed={{.State.OOMKilled}} error="{{.State.Error}}" started={{.State.StartedAt}} finished={{.State.FinishedAt}}' "$node" 2>&1 || true)"
  echo "--- the host now: $(host_state)"
  echo "--- the kernel's log, lines about memory it took back (none, or not readable, when nothing follows)"
  { dmesg 2>/dev/null || sudo -n dmesg 2>/dev/null || true; } | grep -iE 'out of memory|oom-kill|killed process' | tail -8 || true
  echo "--- the K3s node's own log, its last 200 lines"
  docker logs --tail 200 "$node" 2>&1 || true
}
cleanup() { # this leg's own containers and routes; the rest of the run is the runner's
  code=$?
  [ -z "${mail_requests:-}" ] || kill "$mail_requests" 2>/dev/null || true   # helm-mail.sh
  # A node that stopped answers nothing below: its state and its own log are what is left to read, and they are
  # printed for every failure of the leg (2026-12-26: a hosted run lost the node while it took an image, and the log
  # of that run holds neither).
  if [ "$code" != 0 ] && docker inspect "$node" >/dev/null 2>&1; then node_report >&2; fi
  if [ "$code" != 0 ] && node_runs; then
    {
      kube -n "$namespace" get pods,services,networkpolicies -o wide || true
      kube -n "$tests" get pods -o wide || true
      echo "--- the peer on K3s"; kube -n "$tests" logs peer --tail 20 2>&1 || true
      for program in postfix dovecot rspamd; do echo "--- $program on K3s"; kube -n "$namespace" logs "mail-engine-a-$program-0" --tail 40 2>&1 | grep -v 'no score registered' || true; done
    } >&2
  fi
  docker rm -fv "$node" >/dev/null 2>&1 || true
  # The resolver names the Compose transport again, as before this leg.
  [ -z "${republish:-}" ] || ENGINE_A_ID=$id ENGINE_A_STATE=$state bash "$here/harness.sh" publish >/dev/null 2>&1 || true
  exit "$code"
}
trap cleanup EXIT

# The renderer's inputs and the definitions agree: the revision connects to the workloads by the names and ports of
# the profile's links, and to nothing else.
docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$revision:/input:ro" "$python" \
  python -I -B /mail/tests/engine-a/tool.py links /mail /input | tee -a "$log"

# Admission and the hardening check on what Helm itself renders, before a node exists.
docker run --rm --network none --user "$user" -v "$state/generated/chart:/chart:ro" "$helm_image" \
  template mail-engine-a /chart --namespace "$namespace" "${values[@]}" >"$state/manifests.yaml"
tool images.py admit /mail --image-record /work/record.json --manifests /work/manifests.yaml
tool definitions.py hardening /mail --manifests /work/manifests.yaml

# The volumes the chart expects as claims: Docker volumes, mounted into the node and offered to the cluster by path.
# The revision volumes are staged exactly as on Compose. The queue volume is empty, as a new claim is. The keys are
# not in a claim: the chart reads them from six Secrets (each workload's own and its agent's), which are made below from the run's test keys.
claims=(postfix-queue postfix-revision dovecot-mail dovecot-revision rspamd-revision)
mounts=()
for claim in "${claims[@]}"; do
  docker volume create "${id}_k3s-$claim" >/dev/null
  mounts+=(-v "${id}_k3s-$claim:/engine/$claim")
done
for program in postfix dovecot rspamd; do
  docker run --rm --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    --security-opt no-new-privileges:true --read-only -v "${id}_k3s-$program-revision:/volume" -v "$revision:/input:ro" \
    -v "$root:/mail:ro" "$python" python -I -B /mail/tests/engine-a/tool.py volume "$program" >/dev/null
done
# A path volume is not given to the pod's group by the kubelet, as a provisioned claim would be.
docker run --rm --network none --cap-drop ALL --cap-add CHOWN --security-opt no-new-privileges:true --read-only \
  -v "${id}_k3s-dovecot-mail:/volume" "$python" chown 1000:1000 /volume

cat >"$state/k3s/registries.yaml" <<EOF
mirrors:
  "$registry:5000":
    endpoint: ["http://$registry:5000"]
EOF
# What the test-only pods read and write, offered to them by path: this directory, and the leg's own copies of the
# peer's test keys and of the accounts and senders of the settings fixture. Nothing of it reaches an engine pod.
cp "$state/secrets/peer/cert.pem" "$state/secrets/peer/key.pem" "$state/secrets/peer/peer-test-2026.key" "$state/k3s-run/tls/"
# The control link's test certificates for the client's pod: Mail's, a stranger's and an outsider's, and the
# certificate (not the key) of the authority that issued the agents'.
mkdir -p "$state/k3s-run/keys/control-ca"
cp -r "$state/secrets/control" "$state/k3s-run/keys/"
cp "$state/secrets/control-ca/ca.pem" "$state/k3s-run/keys/control-ca/"
cp "$accounts" "$state/k3s-run/accounts.txt"
cp "$senders" "$state/k3s-run/senders.txt"
note "HOST before the K3s node starts: $(host_state)"
# K3s runs its cloud controller in the server's process and stops the whole server when that controller fails. On a
# hosted runner it asked for a ConfigMap before the role that lets it had been written, and the node stopped seconds
# after it was ready. Nothing here uses it.
docker run -d --privileged --name "$node" --network "$net" --ip "$node_address" --tmpfs /run --tmpfs /var/run \
  -v "$state/k3s/registries.yaml:/etc/rancher/k3s/registries.yaml:ro" "${mounts[@]}" -v "$here:/engine-test/harness:ro" -v "$state/k3s-run:/engine-test/run" "$k3s_image" server \
  --disable traefik --disable servicelb --disable metrics-server --disable coredns --disable local-storage --disable-cloud-controller ${ENGINE_A_K3S_KUBELET:+"--kubelet-arg=$ENGINE_A_K3S_KUBELET"} \
  --node-ip "$node_address" --advertise-address "$node_address" --flannel-iface eth0 --pause-image "$pause" >/dev/null
for _ in $(seq 90); do
  node_runs || fail "the K3s node's container stopped before the node was ready"
  kube get node 2>/dev/null | grep -q ' Ready' && break
  sleep 1
done
kube wait --for=condition=Ready nodes --all --timeout=120s >/dev/null || fail "the K3s node did not become ready"
# Ready is the kubelet's word. The images below go to the node's runtime directly, so the runtime and the API are
# asked themselves before anything is sent: containerd answers on its socket, and the API server reports ready.
settled=
for _ in $(seq 60); do
  node_runs || fail "the K3s node's container stopped after the node was ready"
  if docker exec "$node" ctr -n k8s.io version >/dev/null 2>&1 && [ "$(kube get --raw /readyz 2>/dev/null)" = ok ]; then settled=1; break; fi
  sleep 1
done
[ -n "$settled" ] || fail "the K3s node's runtime or its API did not answer within 60 seconds of the node being ready"

# The images the node cannot pull: by the digests of the lock, from the Docker engine.
carry() { # the Docker engine's name of an image, and what to call it: the image goes to the node's runtime, once
  # An import is not tried again. When one fails, either the node's container has stopped, and a second attempt would
  # only fail the same way, or the runtime refused the image, which is a result. Which it was is said here, and the
  # node's state and log follow from the leg's cleanup.
  local sent=0
  docker save "$1" | docker exec -i "$node" ctr -n k8s.io images import - >/dev/null || sent=$?
  docker rmi "$1" >/dev/null
  [ "$sent" = 0 ] && return 0
  if node_runs; then fail "the node did not take $2: its runtime refused the import or broke it off, with the node's container still running"; fi
  fail "the node did not take $2: the K3s node's container stopped while the image was sent (its state and log follow)"
}
references=$(grep -o '"image": "[^"]*"' "$state/manifests.yaml" | cut -d'"' -f4)
number=0
for reference in $pause $references; do
  case $reference in "$registry":5000/*) continue ;; esac
  docker image inspect "$reference" >/dev/null 2>&1 || docker pull -q "$reference" >/dev/null
  # An archive of a reference by digest carries no name, and the node's runtime cannot use an image it holds without
  # one; so it travels under a name of this run, which is removed from the Docker engine again at once.
  number=$((number + 1))
  carried="$id-carried:$number"
  docker tag "$reference" "$carried"
  carry "$carried" "$reference"
  digest=${reference#*@}
  held=$(docker exec "$node" ctr -n k8s.io images ls "name==docker.io/library/$carried" | awk 'NR == 2 {print $3}')
  [ "$held" = "$digest" ] || fail "the node holds $reference as \"$held\", not by its digest"
  docker exec "$node" ctr -n k8s.io images tag "docker.io/library/$carried" "$reference" >/dev/null
done
# The pinned Python image of the harness, for the test-only pods: under a name of this run, never pulled.
docker tag "$python" "${tool_image#docker.io/library/}"
carry "${tool_image#docker.io/library/}" "the harness's Python image"
docker exec "$node" ctr -n k8s.io images ls "name==$tool_image" | grep -q "$tool_image" || fail "the node does not hold the harness's Python image"

kube apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: $namespace, labels: {pod-security.kubernetes.io/enforce: baseline}}
EOF
# The operator secrets the chart names, with the run's test keys. They never touch a claim or the revision.
docker run --rm --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work:ro" "$python" \
  python -I -B /mail/tests/engine-a/tool.py secret-manifests /work/secrets "$namespace" | kube apply -f - >/dev/null
for claim in "${claims[@]}"; do
  kube apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolume
metadata: {name: $id-$claim}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  hostPath: {path: /engine/$claim, type: Directory}
  claimRef: {namespace: $namespace, name: mail-engine-a-$claim}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: mail-engine-a-$claim, namespace: $namespace}
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: ""
  volumeName: $id-$claim
  resources: {requests: {storage: 1Gi}}
EOF
done

docker exec "$node" cat /etc/rancher/k3s/k3s.yaml >"$state/k3s/kubeconfig"
docker run --rm --network "container:$node" -v "$state/k3s:/k3s:ro" -v "$state/generated/chart:/chart:ro" "$helm_image" \
  upgrade --install mail-engine-a /chart --namespace "$namespace" --kubeconfig /k3s/kubeconfig "${values[@]}" \
  --wait --timeout 180s >"$state/out/helm-install.txt" 2>&1 || {
    cat "$state/out/helm-install.txt" >&2
    kube -n "$namespace" get pods -o wide >&2 || true
    kube -n "$namespace" get events --sort-by=.lastTimestamp 2>/dev/null | tail -15 >&2 || true
    for program in postfix dovecot rspamd; do kube -n "$namespace" logs "mail-engine-a-$program-0" --tail 15 2>&1 | grep -v 'no score registered' >&2 || true; done
    fail "the chart was not installed"
  }
note "PASS the chart is installed on K3s after admission and the hardening check on what Helm renders"

# The digests of the running pods, read from the runtime, against the lock and the run's image record.
digests() {
  local program pod reference running
  for program in postfix dovecot rspamd; do
  pod=mail-engine-a-$program-0
  [ "$(kube -n "$namespace" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].ready}')" = true ] || fail "$pod is not ready"
  reference=$(kube -n "$namespace" get pod "$pod" -o jsonpath='{.spec.containers[0].image}')
  running=$(kube -n "$namespace" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].imageID}')
  echo "$program $reference sha256:${running##*sha256:}"
  done | docker run --rm -i --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work:ro" "$python" \
    python -I -B /mail/tests/engine-a/tool.py running /mail /work/record.json
}
digests | tee -a "$log"

# Each program under the chart's security settings, as the runtime reports it, and its listeners inside the pod.
status() { kube -n "$namespace" exec "mail-engine-a-$1-0" -- /bin/sh -c 'while read -r line; do case $line in Uid:*|CapEff:*|CapBnd:*|NoNewPrivs:*|Seccomp:*) echo "$line";; esac; done </proc/1/status' | tr -s '\t\n' '  '; }
expect_status() { # program, then what its process 1 must report
  local found
  found=$(status "$1")
  [ "$found" = "$2" ] || fail "$1 on K3s reports \"$found\", the profile says \"$2\""
  note "MEASURED $1 on K3s: $found"
}
expect_status postfix "Uid: 0 0 0 0 CapEff: 00000000000000cb CapBnd: 00000000000000cb NoNewPrivs: 1 Seccomp: 2 "
expect_status dovecot "Uid: 1000 1000 1000 1000 CapEff: 0000000000000000 CapBnd: 0000000000000000 NoNewPrivs: 1 Seccomp: 2 "
expect_status rspamd "Uid: 11333 11333 11333 11333 CapEff: 0000000000000000 CapBnd: 0000000000000000 NoNewPrivs: 1 Seccomp: 2 "
transport=$(kube -n "$namespace" get pod mail-engine-a-postfix-0 -o jsonpath='{.status.podIP}')
store=$(kube -n "$namespace" get pod mail-engine-a-dovecot-0 -o jsonpath='{.status.podIP}')
filter=$(kube -n "$namespace" get pod mail-engine-a-rspamd-0 -o jsonpath='{.status.podIP}')
[[ $transport =~ ^[0-9.]+$ && $store =~ ^[0-9.]+$ && $filter =~ ^[0-9.]+$ ]] || fail "the cluster did not report the pods' addresses"

# ---- Probes. None depends on how fast something answers: a probe that must succeed is repeated until it does, and
# one that must be refused is repeated until it is, each for a bounded time. A single attempt is cut off after
# $attempt seconds, from outside the pod, because the images have no common tool for that.
attempt=6
connects() { # namespace, pod, host, port: one TCP connection from inside that pod
  local said
  case $1/$2 in
    "$namespace/mail-engine-a-dovecot-0")
      # The store's image has a shell without network redirections and nothing else but openssl. Its client says
      # CONNECTED once the TCP connection stands, whatever is said on it afterwards; it gets a terminal so that the
      # line is written at once and not held back until a TLS handshake that a plain listener never answers.
      said=$(timeout "$attempt" docker exec "$node" kubectl -n "$1" exec -t "$2" -- /bin/sh -c "openssl s_client -connect $3:$4 </dev/null 2>&1" 2>/dev/null || true)
      grep -q CONNECTED <<<"$said" ;;
    "$tests"/*)
      timeout "$attempt" docker exec "$node" kubectl -n "$1" exec "$2" -- python -I -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4).close()' "$3" "$4" >/dev/null 2>&1 ;;
    *) timeout "$attempt" docker exec "$node" kubectl -n "$1" exec "$2" -- bash -c "exec 3<>/dev/tcp/$3/$4" >/dev/null 2>&1 ;;
  esac
}
open_to() { # what is said on failure, then a probe that must come to succeed
  local what=$1 i; shift
  for i in $(seq 60); do "$@" && return 0; sleep 1; done
  fail "$what"
}
closed_to() { # what is said on failure, then a probe that must come to fail
  local what=$1 i; shift
  for i in $(seq 30); do "$@" || return 0; sleep 1; done
  fail "$what"
}
within() { connects "$namespace" "mail-engine-a-$1-0" "$2" "$3"; }
beside() { connects "$tests" "$1" "$2" "$3"; }   # from a test-only pod: peer or client
looks_up() { # program, name: the pod's own name lookup gives an address
  timeout 30 docker exec "$node" kubectl -n "$namespace" exec "mail-engine-a-$1-0" -- getent hosts "$2" >/dev/null 2>&1
}

# ---- No lease, no program (E-29 on K3s). With the shipped chart alone nothing reaches an agent: the chart opens no
# route to the control port, from Mail or anyone. Each agent runs and listens, and none has started its program: no
# port of the engine takes a connection, inside its own pod either.
for program in postfix dovecot rspamd; do open_to "the agent of $program does not listen on 2610 on K3s" within "$program" 127.0.0.1 2610; done
unleased=0
for port in "$PLAN_SMTP_PORT" "$PLAN_SUBMISSION_PORT"; do unleased=$((unleased + 1)); closed_to "postfix listens on $port on K3s although nobody renewed a lease" within postfix 127.0.0.1 "$port"; done
for port in "$PLAN_IMAPS_PORT" 2424 12345; do unleased=$((unleased + 1)); closed_to "dovecot listens on $port on K3s although nobody renewed a lease" within dovecot 127.0.0.1 "$port"; done
unleased=$((unleased + 1)); closed_to "rspamd listens on 11332 on K3s although nobody renewed a lease" within rspamd 127.0.0.1 11332
for program in postfix dovecot rspamd; do
  kube -n "$namespace" logs "mail-engine-a-$program-0" 2>&1 | grep -q "starts when Mail renews its lease" || fail "the agent of $program on K3s did not say that its program waits for a lease"
  ! kube -n "$namespace" logs "mail-engine-a-$program-0" 2>&1 | grep -q "fp-mail-engine-agent: started " || fail "the agent of $program on K3s started its program without a lease"
done
note "PASS with the shipped chart alone, which opens no route to the agents' control port, each agent on K3s runs, holds the staged revision and has started no program: none of the engine's $unleased ports takes a connection, inside its own pod either (E-29: no lease, no program)"

# ---- The test-only pods, in their own namespace: a synthetic peer and the smoke client. And the one test-only
# opening this leg needs before anything of the engine runs: the agents' control port, for the client's pod alone
# (k3s-test-control-policy.yaml), where the keeper of the leases stands in the place of Mail.
sed -e "s|@IMAGE@|$tool_image|g" -e "s/@UID@/$(id -u)/g" -e "s/@GID@/$(id -g)/g" -e "s/@RESOLVER@/$PLAN_RESOLVER/g" -e "s/@SMTP@/$PLAN_SMTP_PORT/g" \
  "$here/k3s-test-pods.yaml" | grep -v '^#' >"$state/k3s/test-pods.yaml"
sed -e "s/@RESOLVER@/$PLAN_RESOLVER/g" -e "s/@SMTP@/$PLAN_SMTP_PORT/g" -e "s/@SUBMISSION@/$PLAN_SUBMISSION_PORT/g" -e "s/@IMAPS@/$PLAN_IMAPS_PORT/g" \
  "$here/k3s-test-policy.yaml" | grep -v '^#' >"$state/k3s/test-policy.yaml"
! grep -q '@[A-Z]*@' "$state/k3s/test-pods.yaml" "$state/k3s/test-policy.yaml" || fail "a test-only manifest holds a placeholder this leg does not fill"
kube apply -f - <"$state/k3s/test-pods.yaml" >/dev/null
kube -n "$tests" wait --for=condition=Ready pod/peer pod/client --timeout=120s >/dev/null || fail "the test-only pods did not start"
grep -v '^#' "$here/k3s-test-control-policy.yaml" >"$state/k3s/test-control-policy.yaml"
kube -n "$namespace" apply -f - <"$state/k3s/test-control-policy.yaml" >/dev/null
keeper_hosts() { # where the agents are, for the keeper and for whatever else asks them (agents)
  printf 'postfix=%s\ndovecot=%s\nrspamd=%s\n' "$transport" "$store" "$filter" >"$state/k3s-run/out/keeper-hosts"
  agents=("postfix=$transport" "dovecot=$store" "rspamd=$filter")
}
keeper_start() {
  rm -f "$state/k3s-run/out/keeper-stop"
  docker exec -d "$node" kubectl -n "$tests" exec client -- /bin/sh -c 'KEEPER_STOP=/out/keeper-stop exec python -I -B /harness/keeper.py /keys @/out/keeper-hosts >>/out/keeper.log 2>&1'
}
keeper_hosts
keeper_start

# ---- The listeners, inside each pod, and how the pods look names up.
for port in "$PLAN_SMTP_PORT" "$PLAN_SUBMISSION_PORT"; do open_to "postfix does not listen on $port on K3s" within postfix 127.0.0.1 "$port"; done
for port in "$PLAN_IMAPS_PORT" 2424 12345; do open_to "dovecot does not listen on $port on K3s" within dovecot 127.0.0.1 "$port"; done   # and the control of the store's own probe
open_to "rspamd does not listen on 11332 on K3s" within rspamd 127.0.0.1 11332
for program in postfix dovecot rspamd; do
  asked=$(kube -n "$namespace" exec "mail-engine-a-$program-0" -- /bin/sh -c 'while read -r line; do echo "$line"; done </etc/resolv.conf' | tr -s '\n' ' ')
  [ "$asked" = "nameserver $PLAN_RESOLVER " ] || fail "$program on K3s would ask \"$asked\", not only the resolver the revision names"
done
[ "$(kube -n "$namespace" exec mail-engine-a-postfix-0 -- getent hosts dovecot | tr -s ' ')" = "$store_address dovecot" ] || fail "the transport does not know the store by its fixed address"
[ "$(kube -n "$namespace" exec mail-engine-a-postfix-0 -- getent hosts rspamd | tr -s ' ')" = "$filter_address rspamd" ] || fail "the transport does not know the filter by its fixed address"
note "PASS with their leases renewed by the keeper in the client's pod, the three pods run their programs under the chart's security settings and listen; each would ask only the resolver $PLAN_RESOLVER, and the transport knows dovecot and rspamd by host aliases for their fixed cluster addresses, with no name lookup (E-23)"

# ---- Nothing is published.
[ -z "$(kube get services -A -o jsonpath='{range .items[?(@.spec.type!="ClusterIP")]}{.metadata.name}{"\n"}{end}')" ] || fail "a Service is not cluster-internal"
services=$(kube -n "$namespace" get services -o jsonpath='{range .items[*]}{.metadata.name}={.spec.clusterIP}:{.spec.ports[*].port}{.spec.externalIPs}{" "}{end}')
[ "$services" = "mail-engine-a-dovecot=$store_address:2424 12345 mail-engine-a-postfix=None: mail-engine-a-rspamd=$filter_address:11332 " ] \
  || fail "the engine's Services are \"$services\", not exactly the store's and the filter's internal ports"
[ -z "$(kube get ingress -A -o name 2>/dev/null)" ] || fail "the cluster holds an Ingress"
[ -z "$(kube -n "$namespace" get pods -o jsonpath='{range .items[*]}{.spec.hostNetwork}{.spec.containers[*].ports}{end}')" ] || fail "a pod of the engine uses the host's network or declares a port"
[ -z "$(docker port "$node")" ] || fail "the K3s node publishes a port"

# ---- The engine's namespace holds the chart's policies and the one test-only opening of the control port (above).
peer=$(kube -n "$tests" get pod peer -o jsonpath='{.status.podIP}')
[[ $peer =~ ^[0-9.]+$ ]] || fail "the cluster did not report the peer's address"
policies=$(kube get networkpolicies -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" "}{end}')
[ "$policies" = "$namespace/mail-engine-a $namespace/mail-engine-a-dovecot $namespace/mail-engine-a-postfix $namespace/mail-engine-a-rspamd $namespace/test-only-control " ] \
  || fail "the cluster holds the policies \"$policies\", not exactly the chart's and the test-only opening of the control port"

# ---- The shipped chart, with the one test-only opening of the control port to the client's pod. Without that
# opening no program runs (above), and a refusal below would show nothing.
# The controls: without them a refusal below could be a probe that never works.
open_to "the transport cannot reach the store on 2424 by its name, which the chart allows" within postfix dovecot 2424
open_to "the transport cannot reach the store on 12345 by its name, which the chart allows" within postfix dovecot 12345
open_to "the transport cannot reach the filter on 11332 by its name, which the chart allows" within postfix rspamd 11332
open_to "the peer's pod does not listen, so the refusals would show nothing" beside client "$peer" 25
open_to "a pod without the engine's policy cannot reach the test network, so the refusals would show nothing" beside client "$compose_peer" 25
shut=0
no() { shut=$((shut + 1)); closed_to "$@"; }
# Among the workloads: only the links of the profile.
no "the transport reached the store's IMAP port, which is no link of the profile" within postfix "$store" "$PLAN_IMAPS_PORT"
no "the store reached the filter" within dovecot "$filter" 11332
no "the store reached the transport" within dovecot "$transport" "$PLAN_SMTP_PORT"
no "the filter reached the store" within rspamd "$store" 2424
no "the filter reached the store's sign-in port" within rspamd "$store" 12345
no "the filter reached the transport" within rspamd "$transport" "$PLAN_SMTP_PORT"
# Into the engine: pods of another namespace, by pod address and by cluster address.
for target in "$transport $PLAN_SMTP_PORT" "$transport $PLAN_SUBMISSION_PORT" "$store $PLAN_IMAPS_PORT" "$store 2424" "$store 12345" "$filter 11332" \
              "$store_address 2424" "$store_address 12345" "$filter_address 11332"; do
  # shellcheck disable=SC2086
  no "a pod outside the engine reached $target" beside client $target
done
no "the synthetic peer reached the transport with only the shipped chart applied" beside peer "$transport" "$PLAN_SMTP_PORT"
# The agents' control port: the chart opens it to nobody, the other workloads included (the route from Mail is the
# operator's and an owner question). Only the client's pod reaches it, through the test-only opening.
for target in "$transport" "$store" "$filter"; do no "a pod outside the engine, other than the client's, reached an agent at $target" beside peer "$target" 2610; done
no "the transport reached the store's agent" within postfix "$store" 2610
no "the transport reached the filter's agent" within postfix "$filter" 2610
no "the store reached the transport's agent" within dovecot "$transport" 2610
no "the filter reached the transport's agent" within rspamd "$transport" 2610
# Out of the engine: a pod of another namespace, the test network, the node, the cluster's own address, any name lookup.
for program in postfix dovecot rspamd; do
  no "$program reached the synthetic peer with only the shipped chart applied" within "$program" "$peer" 25
  no "$program reached the test network" within "$program" "$compose_peer" 25
  no "$program reached the node" within "$program" "$node_address" 6443
  no "$program reached the cluster's API address" within "$program" 10.43.0.1 443
done
no "the transport looked a name up with only the shipped chart applied" looks_up postfix mx.peer.test
no "the filter's pod looked a name up with only the shipped chart applied" looks_up rspamd mx.peer.test
note "PASS the shipped chart is closed (E-20, on Helm; with the one test-only opening of the agents' control port to the client's pod, without which no program of the engine runs): no Service is published and none has a port but the store's 2424 and 12345 and the filter's 11332; there is no Ingress, host port or host network; the transport reaches the store and the filter on exactly those ports by name; and $shut other connections were refused: among the workloads, from pods of another namespace into the engine by pod and by cluster address, from each workload to a pod of another namespace, the test network, the node and the cluster's API address, and every name lookup"
# E-20 from outside the cluster, with the shipped chart: the node's address is asked on every mail port from a
# container outside the run's network and from the host, and on the whole node port range from the host
# (tests/engine-a/reach.sh). Written on 2026-12-26 and NOT run when it was added.
ENGINE_A_ID=$id ENGINE_A_STATE=$state bash "$here/reach.sh" k3s | tee -a "$log"

# ---- The test-only openings: the peer's pod, the client's pod and the test resolver, each by its port. Not part of the chart.
kube -n "$namespace" apply -f - <"$state/k3s/test-policy.yaml" >/dev/null
# The resolver names the transport's pod and the peer's pod for the rest of this leg.
republish=1
ENGINE_A_ID=$id ENGINE_A_STATE=$state bash "$here/harness.sh" publish "$transport" "$peer" >/dev/null
open_to "the synthetic peer cannot reach the transport although the test-only policy allows it" beside peer "$transport" "$PLAN_SMTP_PORT"
open_to "the client cannot reach the transport although the test-only policy allows it" beside client "$transport" "$PLAN_SMTP_PORT"
open_to "the client cannot reach the submission port although the test-only policy allows it" beside client "$transport" "$PLAN_SUBMISSION_PORT"
open_to "the client cannot reach the store's IMAP port although the test-only policy allows it" beside client "$store" "$PLAN_IMAPS_PORT"
open_to "the transport cannot reach the synthetic peer although the test-only policy allows it" within postfix "$peer" 25
open_to "the transport cannot look up the peer's name although the test-only policy allows it" looks_up postfix mx.peer.test
# What the test-only policy does not open stays shut.
opened=$shut
no "the client reached the store's delivery port" beside client "$store" 2424
no "the client reached the store's sign-in port" beside client "$store_address" 12345
no "the client reached the filter" beside client "$filter" 11332
no "the synthetic peer reached the submission port" beside peer "$transport" "$PLAN_SUBMISSION_PORT"
no "the synthetic peer reached the store's IMAP port" beside peer "$store" "$PLAN_IMAPS_PORT"
no "the store reached the synthetic peer" within dovecot "$peer" 25
no "the filter reached the synthetic peer" within rspamd "$peer" 25
no "the transport reached the client's pod" within postfix "$(kube -n "$tests" get pod client -o jsonpath='{.status.podIP}')" 25
no "the transport reached the test network beyond the resolver" within postfix "$compose_peer" 25
no "the transport reached the node" within postfix "$node_address" 6443
no "the transport reached an address outside the test network" within postfix 198.51.100.7 25
no "the store's pod looked a name up" looks_up dovecot mx.peer.test
# The agents' control port, opened by the test-only policy to the client's pod alone, in the place of Mail.
for target in "$transport" "$store" "$filter"; do
  open_to "the client cannot reach the agent at $target although the test-only policy allows it" beside client "$target" 2610
  no "the synthetic peer reached the agent at $target" beside peer "$target" 2610
done
no "the store reached the transport's agent with the test-only policy applied" within dovecot "$transport" 2610
note "PASS the test-only openings (tests/engine-a/k3s-test-policy.yaml, no part of the chart) let the peer's pod in on $PLAN_SMTP_PORT, the client's pod in on $PLAN_SMTP_PORT, $PLAN_SUBMISSION_PORT and $PLAN_IMAPS_PORT, the transport out to the peer's pod on 25, and the transport and the filter out to the test resolver on 53; $((shut - opened)) further connections stay refused"

# ---- The smoke cases, from the same file as on Compose.
aim() { # what the client is told of the engine, at the addresses the pods have now
cat >"$state/target-k3s.env" <<EOF
TARGET_NAME=engine-a-k3s
TARGET_NETWORK=$tests
TARGET_SMTP_HOST=$transport
TARGET_SMTP_PORT=$PLAN_SMTP_PORT
TARGET_SUBMISSION_HOST=$transport
TARGET_SUBMISSION_PORT=$PLAN_SUBMISSION_PORT
TARGET_IMAP_HOST=$store
TARGET_IMAPS_PORT=$PLAN_IMAPS_PORT
TARGET_RESOLVER=$PLAN_RESOLVER
TARGET_DOMAINS=$PLAN_DOMAINS
EOF
mapfile -t target <"$state/target-k3s.env"
}
aim
smoke() { kube -n "$tests" exec client -- env "${target[@]}" python -I -B /harness/smoke.py "$@"; }
greets() { # the transport greets on both ports and the store inside TLS, as the client sees them
  timeout 30 docker exec "$node" kubectl -n "$tests" exec client -- env "${target[@]}" python -I -c '
import os, socket, ssl, sys
E = os.environ
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); tls.check_hostname = False; tls.verify_mode = ssl.CERT_NONE
for name in ("SMTP", "SUBMISSION"):
    with socket.create_connection((E["TARGET_%s_HOST" % name], int(E["TARGET_%s_PORT" % name])), timeout=5) as s:
        if not s.recv(200).startswith(b"220"): sys.exit(1)
with tls.wrap_socket(socket.create_connection((E["TARGET_IMAP_HOST"], int(E["TARGET_IMAPS_PORT"])), timeout=5)) as s:
    if not s.recv(200).startswith(b"* OK"): sys.exit(1)' >/dev/null 2>&1
}
queued() { kube -n "$namespace" exec mail-engine-a-postfix-0 -- postqueue -c /revision/current/postfix -j; }
settle() { # until the transport holds no message, for at most 120 seconds
  local i left
  for i in $(seq 240); do
    left=$(queued | grep -c . || true)
    [ "$left" = 0 ] && return 0
    [ $((i % 30)) = 1 ] && { kube -n "$namespace" exec mail-engine-a-postfix-0 -- postqueue -c /revision/current/postfix -f >/dev/null 2>&1 || true; }
    sleep 0.5
  done
  fail "the transport on K3s still holds $left messages"
}
verdict() { kube -n "$namespace" logs mail-engine-a-rspamd-0 2>&1 | helper verdict "$@"; }
open_to "the engine on K3s does not greet the client" greets
smoke | tee -a "$log"
verdict "$(cat "$state/k3s-run/out/subject-forged.txt")" R_SPF_FAIL DMARC_POLICY_REJECT | tee "$state/out/verdicts-k3s.txt" | grep -q ': add header, ' \
  || fail "the filter on K3s did not decide to mark the forged message"
verdict "$(cat "$state/k3s-run/out/subject-signed.txt")" R_SPF_ALLOW R_DKIM_ALLOW DMARC_POLICY_ALLOW | tee -a "$state/out/verdicts-k3s.txt" | grep -q ': no action, score 0\.00 ' \
  || fail "the filter on K3s did not pass the signed message with a score of nothing"
verdict "$(cat "$state/k3s-run/out/subject-unreachable.txt")" R_SPF_DNSFAIL ARC_DNSFAIL | tee -a "$state/out/verdicts-k3s.txt" | grep -q ': add header, ' \
  || fail "the filter on K3s did not decide to mark the message of a domain whose lookups fail"
tee -a "$log" <"$state/out/verdicts-k3s.txt"
settle
[ "$(queued | grep -c -F '@outside.test"' || true)" = 0 ] || fail "a message for another domain is queued on K3s"

# ---- What the rest of this leg reads from the node, and does there (piece 8c-17). The node is a container of the
# run, and every process of a pod is a process of the node: the node's runtime names the first process of a pod's
# container, which is the agent, and the node reads /proc for the others and can signal each. Nothing here goes
# through a pod's own tools, so a pod whose agent is stopped where it stands can still be read.
h() { ENGINE_A_ID=$id ENGINE_A_STATE=$state bash "$here/harness.sh" "$@"; }
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.2f", b - a }'; }
until_after() { while awk -v took="$(since "$1")" -v wanted="$2" 'BEGIN { exit !(took < wanted) }'; do sleep 0.2; done; }   # MOMENT SECONDS
task() { # program: the number the node has for the first process of the pod's one container, the agent
  local container pid
  container=$(kube -n "$namespace" get pod "mail-engine-a-$1-0" -o jsonpath='{.status.containerStatuses[0].containerID}')
  pid=$(docker exec "$node" ctr -n k8s.io tasks ls | awk -v c="${container#containerd://}" '$1 == c && $3 == "RUNNING" {print $2}')
  [[ $pid =~ ^[0-9]+$ ]] || fail "the node's runtime names no running task for the container of $1 on K3s"
  echo "$pid"
}
processes() { # that number: "UID COMMAND STATE" of every process in the same process namespace, which is the container's.
  # STATE is the letter of /proc/PID/status: Z is a process that has ended and that its parent has not collected yet.
  docker exec "$node" sh -c '
ns=$(readlink "/proc/$0/ns/pid") || exit 1
for p in /proc/[0-9]*; do
  [ "$(readlink "$p/ns/pid" 2>/dev/null)" = "$ns" ] || continue
  uid= state=
  while read -r key value _; do case $key in Uid:) uid=$value ;; State:) state=$value ;; esac; done 2>/dev/null <"$p/status"
  comm=$(cat "$p/comm" 2>/dev/null) || continue
  if [ -n "$uid" ]; then echo "$uid $comm ${state:-?}"; fi
done
exit 0' "$1"
}
# An ended process that waits to be collected (Z) is not counted: it runs nothing and holds no socket, and the agent
# counts it the same way (runs() in src/engine/a/agent/main.rs). While the agent is stopped where it stands it
# collects nothing, so the program the watcher ended stays in the table until the agent goes on. A state that could
# not be read is counted.
programs() { # that number: the processes of the container that are not the agent's and have not ended, as "harness.sh programs" gives them on Compose. None: it takes no work.
  processes "$1" | awk '$2 != "fp-mail-engine-" && $3 != "Z" {print $2}' | sort | uniq -c | awk '{printf "%s%s x%s", sep, $2, $1; sep=", "} END {print ""}'
}
signal() { docker exec "$node" sh -c "kill -$1 $2"; }   # STOP, CONT or KILL, and the number
profile() { # the recorded hardening profile against the pods as the cluster admitted them and as the node runs them (E-23)
  local program file pid
  mkdir -p "$state/out/profile-k3s"
  [ "$(kube get namespace "$namespace" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" = baseline ] \
    || fail "the engine's namespace on K3s is not held to the baseline pod security level"
  for program in postfix dovecot rspamd; do
    for file in status mountinfo; do
      kube -n "$namespace" exec "mail-engine-a-$program-0" -- /bin/sh -c 'while read -r line; do printf "%s\n" "$line"; done <"/proc/1/$0"' "$file" >"$state/out/profile-k3s/$program.$file"
    done
    pid=$(task "$program")
    processes "$pid" | awk '{print $1, $2}' >"$state/out/profile-k3s/$program.processes"
    # And the root file system refuses a write by the workload's own user: in the transport that is root, with DAC_OVERRIDE.
    ! kube -n "$namespace" exec "mail-engine-a-$program-0" -- /bin/sh -c ': >/written-by-the-harness' >/dev/null 2>&1 \
      || fail "$program on K3s let its root file system be written"
  done
  kube -n "$namespace" get pods -o json | helper profile-k3s /mail /work/out/profile-k3s
}
profile | tee -a "$log"
# The filter taken away: its StatefulSet has no pod. The transport must fail closed, and work again afterwards.
# As on Compose it is taken in the middle of a message, and the case that sends it asks for the stop and the start.
rm -f "$state/k3s-run/out"/ask-filter-* "$state/k3s-run/out"/done-filter-*
smoke the-filter-lost-inside-a-message-defers-it >"$state/out/filter-lost-k3s.txt" 2>&1 &
inside=$!
asks() { # what the case beside this asks for; a case that ended without asking has failed
  while [ ! -e "$state/k3s-run/out/ask-$1" ]; do
    kill -0 "$inside" 2>/dev/null || { cat "$state/out/filter-lost-k3s.txt" >&2; fail "the case of the filter lost inside a message ended on K3s before it asked for $1"; }
    sleep 0.1
  done
}
asks filter-stop
kube -n "$namespace" scale statefulset mail-engine-a-rspamd --replicas=0 >/dev/null
kube -n "$namespace" wait --for=delete pod/mail-engine-a-rspamd-0 --timeout=120s >/dev/null
: >"$state/k3s-run/out/done-filter-stop"
asks filter-start
smoke without-the-filter-mail-is-deferred | tee -a "$log"
# Before the filter starts again: the same admission and hardening check on what Helm renders.
tool images.py admit /mail --image-record /work/record.json --manifests /work/manifests.yaml >/dev/null
tool definitions.py hardening /mail --manifests /work/manifests.yaml >/dev/null
kube -n "$namespace" scale statefulset mail-engine-a-rspamd --replicas=1 >/dev/null
kube -n "$namespace" rollout status statefulset/mail-engine-a-rspamd --timeout=180s >/dev/null
# The filter's pod is a new one, with a new address and an agent that holds no lease: the keeper is told where it is.
filter=$(kube -n "$namespace" get pod mail-engine-a-rspamd-0 -o jsonpath='{.status.podIP}')
keeper_hosts
open_to "rspamd does not listen again on K3s" within rspamd 127.0.0.1 11332
open_to "the transport does not reach the filter again" within postfix rspamd 11332
open_to "the engine on K3s does not greet the client again" greets
: >"$state/k3s-run/out/done-filter-start"
wait "$inside" || { cat "$state/out/filter-lost-k3s.txt" >&2; fail "the case of the filter lost inside a message failed on K3s"; }
tee -a "$log" <"$state/out/filter-lost-k3s.txt"
smoke receive-in-each-organization >/dev/null
settle

# ---- The resolver taken away, as on Compose (E-23: the same cases). It is the run's one resolver, a container of
# the test network, which the transport's and the filter's pod reach through the node. Ordinary mail must be deferred,
# not filed in Junk, and be delivered to the inbox again when the resolver is back. Starting it again publishes the
# records of the Compose transport, so the records of this leg are published after it.
h stop resolver
smoke without-the-resolver-mail-is-deferred | tee -a "$log"
h start resolver >/dev/null
h publish "$transport" "$peer" >/dev/null
smoke receive-in-each-organization signed-peer-mail-reaches-the-inbox >/dev/null
settle
note "PASS without the resolver ordinary mail is deferred on K3s with a temporary error and filed nowhere; with it back, mail is delivered to the inbox again (E-23: the case of the Compose leg)"

# ---- Every pod of the engine killed at once, as "harness.sh kill all" does on Compose: deleted without a grace
# period, so that each StatefulSet makes a new pod, which the cluster admits anew. Before that the same admission and
# hardening check on what Helm renders, as before every start. The new pods have new addresses and agents without a
# lease: the keeper, the client and the resolver are told where they are.
replaced() { # program, the identifier of the pod it had: until another pod of that name is ready
  local i found
  for i in $(seq 180); do
    found=$(kube -n "$namespace" get pod "mail-engine-a-$1-0" -o jsonpath='{.metadata.uid} {.status.containerStatuses[0].ready}' 2>/dev/null || true)
    [ -n "$found" ] && [ "${found% *}" != "$2" ] && [ "${found#* }" = true ] && return 0
    sleep 1
  done
  fail "no new pod of $1 was ready on K3s within 180 seconds of the old one being deleted"
}
located() { # where the three pods are now
  transport=$(kube -n "$namespace" get pod mail-engine-a-postfix-0 -o jsonpath='{.status.podIP}')
  store=$(kube -n "$namespace" get pod mail-engine-a-dovecot-0 -o jsonpath='{.status.podIP}')
  filter=$(kube -n "$namespace" get pod mail-engine-a-rspamd-0 -o jsonpath='{.status.podIP}')
  [[ $transport =~ ^[0-9.]+$ && $store =~ ^[0-9.]+$ && $filter =~ ^[0-9.]+$ ]] || fail "the cluster did not report the new pods' addresses"
  keeper_hosts
  aim
  h publish "$transport" "$peer" "${mail_pod:-}" >/dev/null   # and Mail's test pod, once there is one (helm-mail.sh)
}
declare -A had
for program in postfix dovecot rspamd; do had[$program]=$(kube -n "$namespace" get pod "mail-engine-a-$program-0" -o jsonpath='{.metadata.uid}'); done
tool images.py admit /mail --image-record /work/record.json --manifests /work/manifests.yaml >/dev/null
tool definitions.py hardening /mail --manifests /work/manifests.yaml >/dev/null
kube -n "$namespace" delete pod mail-engine-a-postfix-0 mail-engine-a-dovecot-0 mail-engine-a-rspamd-0 --force --grace-period=0 >/dev/null 2>&1
for program in postfix dovecot rspamd; do replaced "$program" "${had[$program]}"; done
located
for port in "$PLAN_SMTP_PORT" "$PLAN_SUBMISSION_PORT"; do open_to "postfix does not listen on $port again on K3s after its pod was killed" within postfix 127.0.0.1 "$port"; done
for port in "$PLAN_IMAPS_PORT" 2424 12345; do open_to "dovecot does not listen on $port again on K3s after its pod was killed" within dovecot 127.0.0.1 "$port"; done
open_to "rspamd does not listen again on K3s after its pod was killed" within rspamd 127.0.0.1 11332
open_to "the engine on K3s does not greet the client after its pods were killed" greets
# The policies name the pods by their labels; the node applies them to the new addresses a moment after the pods start.
open_to "the transport cannot reach the store again after the pods were killed" within postfix dovecot 2424
open_to "the transport cannot reach the store's sign-in port again after the pods were killed" within postfix dovecot 12345
open_to "the transport cannot reach the filter again after the pods were killed" within postfix rspamd 11332
open_to "the synthetic peer cannot reach the transport again after the pods were killed" beside peer "$transport" "$PLAN_SMTP_PORT"
open_to "the transport cannot reach the synthetic peer again after the pods were killed" within postfix "$peer" 25
open_to "the transport cannot look up the peer's name again after the pods were killed" looks_up postfix mx.peer.test
digests >/dev/null
expect_status postfix "Uid: 0 0 0 0 CapEff: 00000000000000cb CapBnd: 00000000000000cb NoNewPrivs: 1 Seccomp: 2 "
expect_status dovecot "Uid: 1000 1000 1000 1000 CapEff: 0000000000000000 CapBnd: 0000000000000000 NoNewPrivs: 1 Seccomp: 2 "
expect_status rspamd "Uid: 11333 11333 11333 11333 CapEff: 0000000000000000 CapBnd: 0000000000000000 NoNewPrivs: 1 Seccomp: 2 "
smoke receive-in-each-organization | tee -a "$log"
settle
note "PASS after all three pods of the engine were deleted without a grace period, new pods start through the same checks with the images of the lock and the run's record, under the same users and capabilities, and with their leases renewed mail is delivered (E-23: the case of the Compose leg)"
# The agents' control link on K3s, asked from the client's pod without Mail's code: each agent reports the revision
# it started its program with, to Mail's certificate only, and refuses what is not one of its verbs. Mail's adapter
# itself is not run on K3s: the chart opens no route from Mail to the agents.
filter=$(kube -n "$namespace" get pod mail-engine-a-rspamd-0 -o jsonpath='{.status.podIP}')   # the filter's pod is a new one
open_to "the client cannot reach the new filter pod's agent" beside client "$filter" 2610
kube -n "$tests" exec client -- python -I -B /harness/control.py /keys "postfix=$transport" "dovecot=$store" "rspamd=$filter" | tee -a "$log"
# control.py takes every place of each agent for a while: nobody renews meanwhile, the program stops, and starts
# again with the keeper's next renewal.
open_to "the engine on K3s does not greet the client again after the control link was probed" greets
# ---- The lease on K3s, at the level of the control link (E-29). The keeper stops: nobody renews. From the client's
# pod, every 200 ms: the transport greets nobody and the store offers no sign-in, within 5 seconds, and for 2 seconds
# more. Each agent then reports no program and one lapse more. With the keeper back the engine greets again.
report() { kube -n "$tests" exec client -- python -I -B /harness/keeper.py /keys --report "postfix=$transport" "dovecot=$store" "rspamd=$filter"; }
before=$(report | sed 's/.*lapses=\([0-9]*\).*/\1/' | tr '\n' ' ')
[ "$(report | grep -c 'running=True leased=True')" = 3 ] || { report >&2; fail "a program on K3s does not run under a lease before the keeper is stopped"; }
lapse=$(kube -n "$tests" exec client -- env "${target[@]}" python -I -c '
import os, socket, ssl, sys, time
E = os.environ
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); tls.check_hostname = False; tls.verify_mode = ssl.CERT_NONE
def smtp():
    try:
        with socket.create_connection((E["TARGET_SMTP_HOST"], int(E["TARGET_SMTP_PORT"])), timeout=2) as s: return s.recv(200).startswith(b"220")
    except OSError: return False
def imap():
    try:
        with tls.wrap_socket(socket.create_connection((E["TARGET_IMAP_HOST"], int(E["TARGET_IMAPS_PORT"])), timeout=2)) as s: return s.recv(200).startswith(b"* OK")
    except (OSError, ssl.SSLError): return False
if not (smtp() and imap()): sys.exit("FAIL the engine does not take work before the keeper is stopped")
open("/out/keeper-stop", "w").close()
moment, last, attempts = time.time(), {"smtp": 0.0, "imap": 0.0}, 0
while time.time() < moment + 7:
    began = time.time()
    for name, probe in (("smtp", smtp), ("imap", imap)):
        if probe(): last[name] = time.time() - moment
        elif time.time() - moment > 5: attempts += 1
    time.sleep(max(0.0, 0.2 - (time.time() - began)))
late = sorted(name for name, at in last.items() if at > 5)
if late or not attempts: sys.exit("FAIL %s still took work %.1f s after the last renewal could have been sent" % (", ".join(late) or "nothing was asked", max(last.values())))
print("the transport last greeted %.2f s and the store last offered a sign-in %.2f s after the keeper was stopped, and %d attempts in the 2 seconds after the bound were not taken" % (last["smtp"], last["imap"], attempts))') \
  || fail "the engine on K3s took work without a lease"
after=$(report | sed 's/.*lapses=\([0-9]*\).*/\1/' | tr '\n' ' ')
[ "$(report | grep -c 'running=False leased=False')" = 3 ] || { report >&2; fail "an agent on K3s reports a program or a lease although nobody renews"; }
expected=$(for count in $before; do printf '%s ' $((count + 1)); done)
[ "$after" = "$expected" ] || fail "the lapses on K3s went from \"$before\" to \"$after\"; each program was to stop once"
keeper_start
open_to "the engine on K3s does not greet the client again after its leases were renewed" greets
[ "$(report | grep -c 'running=True leased=True')" = 3 ] || { report >&2; fail "a program on K3s did not start again when its lease was renewed"; }
note "PASS the lease on K3s, at the level of the control link: with nobody renewing, $lapse; each agent then reported no program and one lapse more; with renewals back all three programs run again. Mail's own adapter is not run on K3s (the chart opens no route from Mail to the agents), so the cases with Mail (a revocation during a cut, a partial rollout) are shown on Compose only (E-29)"

# ---- Revisions over the control link on K3s (E-7, E-29; piece 8c-17). Mail's adapter does not run here, so revise.py
# says to the agents what the adapter says (wire.rs), from the client's pod with Mail's test certificate. The
# revisions are the run's rendered one and two copies of it with one change each, made by revise.py: a comment line in
# each program's configuration ("other": every part is another, so every program must read it), and the one line of
# the store's configuration that Mail's own live case replaces so that the store's checker refuses it ("refused").
# They are no revisions of Mail's renderer. Where Mail would stop renewing, the keeper is stopped: from the moment a
# switch begins Mail renews the revision before nowhere, and a program runs only under the lease its own switch gave
# it until all three run the new one (src/engine/a/lease.rs). The keeper by itself renews whatever each agent has in
# force, which Mail never does, so it is stopped before every switch and started when one revision is in force everywhere.
revise() { # revise.py in the client's pod. Its lines go to the leg's record, and to the run's output when it fails.
  local out
  if out=$(kube -n "$tests" exec client -- python -I -B /harness/revise.py "$@" 2>&1); then echo "$out" >>"$log"; else echo "$out" >&2; return 1; fi
}
lapses_of() { report | awk -v p="$1" '$1 == p { for (i = 2; i <= NF; i++) if ($i ~ /^lapses=/) { sub("lapses=", "", $i); print $i } }'; }
keeper_stop() { # the keeper ends, and is gone before anything else is done
  local i left
  : >"$state/k3s-run/out/keeper-stop"
  for i in $(seq 100); do
    left=$(kube -n "$tests" exec client -- python -I -c '
import os
found = 0
for name in os.listdir("/proc"):
    if name.isdigit():
        try:
            with open("/proc/%s/cmdline" % name, "rb") as file: found += b"/harness/keeper.py\0/keys\0@" in file.read()
        except OSError: pass
print(found)')
    [ "$left" = 0 ] && return 0
    sleep 0.2
  done
  fail "the keeper in the client's pod on K3s did not end"
}
gone_within() { # the agent's number at the node, a moment: until its container holds no process of its program. The seconds that took; more than 5 fail.
  local left took
  while :; do
    left=$(programs "$1")
    took=$(since "$2")
    if awk -v took="$took" 'BEGIN { exit !(took > 5) }'; then
      if [ -n "$left" ]; then echo "FAIL the program still runs ($left) $took s after the moment; every process of the container, with its state: $(processes "$1" | tr '\n' ';')" >&2; else echo "FAIL the program was seen gone only $took s after the moment" >&2; fi
      return 1
    fi
    [ -z "$left" ] && { echo "$took"; return 0; }
    sleep 0.1
  done
}
restarts() { kube -n "$namespace" get pod "mail-engine-a-$1-0" -o jsonpath='{.status.containerStatuses[0].restartCount}'; }
restarted() { # program, how often its container had been started again: until it has been once more, and runs
  local i found
  for i in $(seq 180); do
    found=$(kube -n "$namespace" get pod "mail-engine-a-$1-0" -o jsonpath='{.status.containerStatuses[0].restartCount} {.status.containerStatuses[0].ready}' 2>/dev/null || true)
    [[ $found =~ ^([0-9]+)\ true$ ]] && [ "${BASH_REMATCH[1]}" -gt "$2" ] && return 0
    sleep 1
  done
  fail "the container of $1 on K3s did not run again within 180 seconds of its agent being killed"
}
converge() { # number, directory: staged where it is not whole, put in force wherever it is not, and then renewed by the keeper
  revise /keys stage "$1" "$2" "${agents[@]}"
  revise /keys switch "$1" "$2" "${agents[@]}"
  keeper_start
  open_to "the engine on K3s does not greet the client with revision $1 in force everywhere" greets
  revise /keys holds "$1" "$2" running "${agents[@]}"
}
mkdir -p "$state/k3s-run/out/revisions"
cp -a "$revision" "$state/k3s-run/out/revisions/base"
revise make /out/revisions/base /out/revisions/other comment
revise make /out/revisions/base /out/revisions/refused refused

# A rejected revision is applied nowhere (E-7). The store's checker refuses its part; the transport and the filter
# stage theirs and are told to discard it, as Mail does; a switch to it, which Mail would never ask for, is refused
# by every agent as not staged; and every agent reports exactly what it reported before, lease and counters included.
revise /keys holds 0 /out/revisions/base running "${agents[@]}"
revise /keys stage 1 /out/revisions/refused --refused dovecot=check-refused "${agents[@]}"
revise /keys holds 0 /out/revisions/base running "${agents[@]}"
open_to "the engine on K3s does not greet the client after a refused revision" greets
note "PASS a revision that the store's own checker refuses is applied nowhere on K3s: the store's agent answered check-refused, the transport and the filter staged their parts and discarded them, a switch to it was refused by all three as not staged, and each agent reported exactly what it reported before: the restored revision, whole, run by its program under a lease (E-7, at the level of the control link)"

# Each agent in turn stopped where it stands, and then killed, during a change of revision (E-29, E-7). Six
# revisions, numbered 2 to 7, alternately the changed copy and the rendered one.
was=0 held=/out/revisions/base number=1 content=base
for program in dovecot postfix rspamd; do
  one=() rest=()
  for agent in "${agents[@]}"; do if [ "${agent%%=*}" = "$program" ]; then one=("$agent"); else rest+=("$agent"); fi; done

  # Stopped where it stands (SIGSTOP from the node; its program and the watcher of its lease go on). The revision is
  # staged everywhere first. Then the change begins: the other two switch, and the stopped agent gives no answer.
  # Within 5 seconds of the moment the change began the program of the stopped agent is gone, and stays gone.
  number=$((number + 1)); if [ "$content" = base ]; then content=other; else content=base; fi
  directory=/out/revisions/$content
  before=$(lapses_of "$program")
  revise /keys stage "$number" "$directory" "${agents[@]}"
  pid=$(task "$program")
  signal STOP "$pid"
  keeper_stop
  moment=$(now)
  gone_within "$pid" "$moment" >"$state/out/gone-k3s.txt" &
  watcher=$!
  revise /keys switch "$number" "$directory" --unanswered "$program" "${agents[@]}"
  wait "$watcher" || fail "the program of $program on K3s was not gone within 5 seconds of a change that its stopped agent did not apply"
  took=$(cat "$state/out/gone-k3s.txt")
  until_after "$moment" 6
  [ -z "$(programs "$pid")" ] || fail "$program on K3s runs again although its agent is stopped where it stands"
  signal CONT "$pid"
  after=
  for _ in $(seq 100); do after=$(lapses_of "$program"); [ "$after" = $((before + 1)) ] && break; sleep 0.2; done
  [ "$after" = $((before + 1)) ] || fail "the agent of $program on K3s, continued, counts $after lapses; it counted $before before it was stopped, and its program was to be stopped once"
  revise /keys holds "$was" "$held" idle "${one[@]}"
  revise /keys holds "$number" "$directory" any "${rest[@]}"
  converge "$number" "$directory"
  note "PASS with the agent of $program stopped where it stands (SIGSTOP from the node) while revision $number was put in force on K3s: the other two programs switched, the stopped agent gave no answer, and its program and everything it started were gone $took s after the change began, ended by the watcher of the lease without the agent, and stayed gone; continued, the agent counted one lapse and reported revision $was, whole, with no program and no lease; pushed again, revision $number was in force everywhere and all three programs ran it under a lease (E-29: an agent paused during a change; E-7: one revision in the end)"
  was=$number held=$directory

  # Killed (SIGKILL from the node to the first process of the container, which ends every process of it; the kubelet
  # starts the container again in the same pod). The revision is staged everywhere, the other two have switched, and
  # this one has not been asked yet. It comes back with the revision before, whole, and runs nothing. A renewal as
  # Mail sends it, naming the one revision that is being put in force, is refused there, so the program does not run
  # beside the other two on another revision; then the revision is pushed again.
  number=$((number + 1)); if [ "$content" = base ]; then content=other; else content=base; fi
  directory=/out/revisions/$content
  revise /keys stage "$number" "$directory" "${agents[@]}"
  keeper_stop
  revise /keys switch "$number" "$directory" "${rest[@]}"
  count=$(restarts "$program")
  pid=$(task "$program")
  signal KILL "$pid"
  restarted "$program" "$count"
  revise /keys holds "$was" "$held" idle "${one[@]}"
  revise /keys renew "$number" "$directory" --refused "$program=not-in-force" "${agents[@]}"
  pid=$(task "$program")
  [ -z "$(programs "$pid")" ] || fail "$program on K3s runs a program on revision $was beside two programs on revision $number"
  converge "$number" "$directory"
  note "PASS with the agent of $program killed (SIGKILL from the node) after revision $number was staged everywhere and the other two programs had switched to it on K3s: its container started again holding revision $was, whole, with no program and no lease; a renewal that names revision $number was taken by the other two and refused there as not in force, and no program ran there; pushed again, revision $number was in force everywhere and all three programs ran it under a lease (E-7: an agent killed during a switch; E-29: an agent killed during a change)"
  was=$number held=$directory
done
smoke receive-in-each-organization reply-reaches-the-peer-signed >/dev/null
settle
profile | tee -a "$log"
note "PASS after 6 changes of revision on K3s, with each agent stopped and killed in turn, mail is received and a signed reply reaches the peer under revision $was, nothing is queued, and the pods are still under the recorded hardening profile"
# ---- E-18 on K3s: the open-relay transcript, the same file as on Compose, from the client's pod. It runs here, after
# every case that signs in: the store answers sign-ins from an address later after a failed one (relay.py). Then the
# transport itself is asked, as on Compose (harness.sh relayed). Written on 2026-12-26 and NOT run when it was added.
kube -n "$tests" exec client -- env "${target[@]}" python -I -B /harness/relay.py | tee "$state/out/relay-k3s.txt" | tee -a "$log"
victim=open-relay-victim
sleep 5   # a message the transport took is handed to a delivery agent at once; its line is in the log by now
kube -n "$namespace" logs mail-engine-a-postfix-0 >"$state/out/relay-transport-k3s.log" 2>&1
refusals=$(grep -c -E "reject: .* to=<[^>]*$victim" "$state/out/relay-transport-k3s.log" || true)
[ "$refusals" -gt 0 ] || fail "the transport's log on K3s holds no refusal for an address with $victim, so it shows nothing"
if grep -E "to=<[^>]*$victim[^>]*>,.* status=" "$state/out/relay-transport-k3s.log" >&2; then fail "the transport on K3s handed a message for an address with $victim to a delivery agent"; fi
settle
[ "$(queued | grep -c -F "$victim" || true)" = 0 ] || fail "the transport's queue on K3s holds an address with $victim"
# The postmaster of the server, as on Compose (harness.sh relayed; postmaster.sh): discarded or delivered, as the revision says.
became=$(bash "$here/postmaster.sh" "$state/out/relay-transport-k3s.log" "$state/out/relay-k3s.txt" "$revision") || exit 1
taken=$(sed -n 's/^POSTMASTER \([0-9A-Za-z][0-9A-Za-z]*\) .*/\1/p' "$state/out/relay-k3s.txt" 2>/dev/null | head -1)
[ -z "$taken" ] || [ "$(queued | grep -c -F "$taken" || true)" = 0 ] || fail "the transport's queue on K3s holds the transcript's message for postmaster ($taken)"
[ "$(queued | grep -c -F '@outside.test"' || true)" = 0 ] || fail "a message for another domain is queued on K3s after the open-relay transcript"
if grep -rlF "$victim" "$state/k3s-run/peer/received" >&2; then fail "the synthetic peer on K3s received a message for an address with $victim"; fi
note "PASS the open-relay transcript on K3s: $(grep -c '^REFUSED' "$state/out/relay-k3s.txt") attempts, each refused with a permanent error and its reply recorded; the transport's own log holds $refusals refusals for the transcript's recipient addresses and not one line of a delivery agent for any of them, its queue is empty, and the peer's pod received nothing for one${taken:+; the message for postmaster without a domain ($taken) was $became by the transport as the revision says, with one line in its log} (E-18)"
cases=$(docker run --rm --network none --user "$user" -v "$state/k3s-run/out:/out:ro" "$python" python -I -c '
import json, sys
results = json.load(open("/out/smoke.json"))
failed = sorted(name for name, result in results.items() if result["result"] != "pass")
if failed or len(results) != 16: sys.exit("FAIL %d cases recorded on K3s, failed: %s" % (len(results), ", ".join(failed) or "none"))
print(len(results))')
cp "$state/k3s-run/out/smoke.json" "$state/out/smoke-k3s.json"
# Nothing was published while mail flowed, and the engine's namespace holds the chart's policies and the test-only ones.
[ -z "$(kube get services -A -o jsonpath='{range .items[?(@.spec.type!="ClusterIP")]}{.metadata.name}{"\n"}{end}')" ] || fail "a Service is not cluster-internal"
[ -z "$(docker port "$node")" ] || fail "the K3s node publishes a port"
note "PASS the $cases smoke cases pass on K3s with the same revision and the same case code as on Compose; the filter's own log gives the same causes; with the filter's pod gone, and with the resolver gone, mail is deferred, and delivered again when each is back; nothing is queued (E-23, protocol level)"

# ---- Mail's own code on K3s (E-7, E-8, E-22), after every case that needs the fixture's revision and accounts.
# shellcheck source=tests/engine-a/helm-mail.sh
. "$here/helm-mail.sh"
