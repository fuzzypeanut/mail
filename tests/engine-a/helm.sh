#!/usr/bin/env bash
# The Helm leg of the Engine A harness (PRD 0093 E-23: "on Compose and on Helm"). Run by tests/engine-a.sh --helm on
# a harness that is up: it uses the run's test network, its registry with the built Postfix image, its image record
# and its staged revision, and installs the generated chart on a disposable K3s node that is on that network only.
#
# What it can show is limited by the chart of piece 8a, and it shows no more than that:
#   - admission and the hardening check on what "helm template" prints, before the install
#   - the three pods start under the chart's security settings, and the runtime's image digests are those of the
#     lock and the run's image record
#   - the chart's NetworkPolicy is in force: a pod outside the engine cannot reach it, and the engine reaches nothing
#     outside itself
# Mail does not flow on Helm: the chart allows no name lookup and no route in or out, and its Services have other
# names than the revision uses (README.md, "Helm"). The smoke cases therefore run on Compose only.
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
# The K3s image that tests/signed/k3s.sh uses, and the sandbox image that K3s version names.
k3s_image=rancher/k3s@sha256:2074403abe1bded11ef3dde09d457e13be8e0b64c218b1c4f8269b4565cfbc65
pause=docker.io/rancher/mirrored-pause@sha256:74c4244427b7312c5b901fe0f67cbc53683d06f4f24c6faee65d4182bf0fa893
net=${id}_engine node=$id-k3s registry=$id-registry node_address=192.0.2.60 peer_address=192.0.2.25
namespace=mail-engine-a
user="$(id -u):$(id -g)"
revision=$(cd "${ENGINE_A_REVISION:?the runner sets ENGINE_A_REVISION}" && pwd)
fail() { echo "FAIL $*" >&2; exit 1; }
tool() { docker run --rm -i --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work:ro" "$python" python -I -B "/mail/tools/engine/$1" "${@:2}"; }
kube() { docker exec -i "$node" kubectl "$@"; }
log="$state/out/helm.txt"
note() { echo "$*" | tee -a "$log"; }
mkdir -p "$state/out" "$state/k3s"
: >"$log"

# Admission and the hardening check on what Helm itself renders, before a node exists.
docker run --rm --network none --user "$user" -v "$state/generated/chart:/chart:ro" "$helm_image" \
  template mail-engine-a /chart --namespace "$namespace" --set engine=a >"$state/manifests.yaml"
tool images.py admit /mail --image-record /work/record.json --manifests /work/manifests.yaml
tool definitions.py hardening /mail --manifests /work/manifests.yaml

# The volumes the chart expects as claims: Docker volumes, mounted into the node and offered to the cluster by path.
# The revision volumes are staged exactly as on Compose. The queue volume is empty, as a new claim is. The keys are
# not in a claim: the chart reads them from three Secrets, which are made below from the run's test keys.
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
docker run -d --privileged --name "$node" --network "$net" --ip "$node_address" --tmpfs /run --tmpfs /var/run \
  -v "$state/k3s/registries.yaml:/etc/rancher/k3s/registries.yaml:ro" "${mounts[@]}" "$k3s_image" server \
  --disable traefik --disable servicelb --disable metrics-server --disable coredns --disable local-storage \
  --node-ip "$node_address" --advertise-address "$node_address" --flannel-iface eth0 --pause-image "$pause" >/dev/null
for _ in $(seq 90); do kube get node 2>/dev/null | grep -q ' Ready' && break; sleep 1; done
kube wait --for=condition=Ready nodes --all --timeout=120s >/dev/null || { docker logs --tail 30 "$node" >&2; fail "the K3s node did not become ready"; }

# The images the node cannot pull: by the digests of the lock, from the Docker engine.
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
  docker save "$carried" | docker exec -i "$node" ctr -n k8s.io images import - >/dev/null || { docker rmi "$carried" >/dev/null; fail "the node did not take $reference"; }
  docker rmi "$carried" >/dev/null
  digest=${reference#*@}
  held=$(docker exec "$node" ctr -n k8s.io images ls "name==docker.io/library/$carried" | awk 'NR == 2 {print $3}')
  [ "$held" = "$digest" ] || fail "the node holds $reference as \"$held\", not by its digest"
  docker exec "$node" ctr -n k8s.io images tag "docker.io/library/$carried" "$reference" >/dev/null
done

kube apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: $namespace, labels: {pod-security.kubernetes.io/enforce: baseline}}
---
apiVersion: v1
kind: Namespace
metadata: {name: outside, labels: {pod-security.kubernetes.io/enforce: baseline}}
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
  upgrade --install mail-engine-a /chart --namespace "$namespace" --kubeconfig /k3s/kubeconfig --set engine=a \
  --wait --timeout 180s >"$state/out/helm-install.txt" 2>&1 || {
    cat "$state/out/helm-install.txt" >&2
    kube -n "$namespace" get pods -o wide >&2 || true
    kube -n "$namespace" get events --sort-by=.lastTimestamp 2>/dev/null | tail -15 >&2 || true
    for program in postfix dovecot rspamd; do kube -n "$namespace" logs "mail-engine-a-$program-0" --tail 15 2>&1 | grep -v 'no score registered' >&2 || true; done
    fail "the chart was not installed"
  }
note "PASS the chart is installed on K3s after admission and the hardening check on what Helm renders"

# The digests of the running pods, read from the runtime, against the lock and the run's image record.
for program in postfix dovecot rspamd; do
  pod=mail-engine-a-$program-0
  [ "$(kube -n "$namespace" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].ready}')" = true ] || fail "$pod is not ready"
  reference=$(kube -n "$namespace" get pod "$pod" -o jsonpath='{.spec.containers[0].image}')
  running=$(kube -n "$namespace" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].imageID}')
  echo "$program $reference sha256:${running##*sha256:}"
done | docker run --rm -i --network none --user "$user" -v "$root:/mail:ro" -v "$state:/work:ro" "$python" \
  python -I -B /mail/tests/engine-a/tool.py running /mail /work/record.json | tee -a "$log"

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
# shellcheck disable=SC1091
. "$state/plan.env"
listens() { # program, then a command in its container that succeeds when the listener answers
  local i
  for i in $(seq 60); do kube -n "$namespace" exec "mail-engine-a-$1-0" -- "${@:2}" >/dev/null 2>&1 && return 0; sleep 1; done
  kube -n "$namespace" logs "mail-engine-a-$1-0" --tail 20 2>&1 | grep -v 'no score registered' >&2 || true
  fail "$1 does not accept a connection on K3s with: ${*:2}"
}
# Postfix accepts the connection but cannot greet: the revision names the filter "rspamd", and in the chart of
# piece 8a neither that name nor any name lookup exists. What it says instead is recorded, not hidden.
listens postfix bash -c "exec 3<>/dev/tcp/127.0.0.1/$PLAN_SMTP_PORT"
listens postfix bash -c "exec 3<>/dev/tcp/127.0.0.1/$PLAN_SUBMISSION_PORT"
greeting=$(kube -n "$namespace" exec mail-engine-a-postfix-0 -- bash -c "read -r -t 20 line </dev/tcp/127.0.0.1/$PLAN_SMTP_PORT; echo \"\$line\"" 2>/dev/null | tr -d '\r' | cut -c1-80 || true)
case $greeting in 220*) ;; *) fail "postfix on K3s answered \"$greeting\"" ;; esac
if kube -n "$namespace" exec mail-engine-a-postfix-0 -- getent hosts rspamd >/dev/null 2>&1; then
  note "MEASURED postfix on K3s greets ($greeting) and finds the filter by name"
else
  note "MEASURED postfix on K3s greets ($greeting) but cannot find the filter by the name the revision uses, so it would refuse every session with a temporary error"
fi
# Dovecot must greet as an IMAP server inside TLS, and end the session when asked to. The client sends LOGOUT and,
# with -quiet, reads until the server closes; so nothing depends on how fast the greeting arrives. (A client whose
# input is already at its end closes right after the handshake, and sees the greeting only when it wins that race.)
imap_session() {
  timeout 30 docker exec "$node" kubectl -n "$namespace" exec mail-engine-a-dovecot-0 -- /bin/sh -c \
    "printf 'a LOGOUT\r\n' | openssl s_client -quiet -connect 127.0.0.1:$PLAN_IMAPS_PORT 2>&1" 2>&1 | tr -d '\r' || true
}
received=
for _ in $(seq 60); do
  received=$(imap_session)
  if grep -q '^\* OK .*IMAP4rev1' <<<"$received" && grep -q '^a OK ' <<<"$received"; then break; fi
  sleep 1
done
if ! { grep -q '^\* OK .*IMAP4rev1' <<<"$received" && grep -q '^a OK ' <<<"$received"; }; then
  kube -n "$namespace" logs mail-engine-a-dovecot-0 --tail 20 >&2 2>&1 || true
  fail "dovecot on K3s gave no IMAP greeting and LOGOUT answer inside TLS on port $PLAN_IMAPS_PORT; the last attempt received: $(printf '%s' "${received:-nothing}" | cut -c1-200 | head -8 | tr '\n' '|')"
fi
note "MEASURED dovecot on K3s greets inside TLS: $(grep -m1 '^\* OK ' <<<"$received" | cut -c1-120)"
listens rspamd bash -c "exec 3<>/dev/tcp/127.0.0.1/11332"
note "PASS the three pods run under the chart's security settings and their listeners accept connections inside the pods (E-23, start only; no mail flows)"

# Nothing is published, and the chart's policy is in force in both directions.
[ -z "$(kube get services -A -o jsonpath='{range .items[?(@.spec.type!="ClusterIP")]}{.metadata.name}{"\n"}{end}')" ] || fail "a Service is not cluster-internal"
[ -z "$(kube -n "$namespace" get services -o jsonpath='{range .items[*]}{.spec.ports}{end}')" ] || fail "a Service of the engine has a port"
[ -z "$(kube get ingress -A -o name 2>/dev/null)" ] || fail "the cluster holds an Ingress"
[ -z "$(docker port "$node")" ] || fail "the K3s node publishes a port"
transport=$(kube -n "$namespace" get pod mail-engine-a-postfix-0 -o jsonpath='{.status.podIP}')
store=$(kube -n "$namespace" get pod mail-engine-a-dovecot-0 -o jsonpath='{.status.podIP}')
reaches() { kube -n "$1" exec "$2" -- bash -c "exec 3<>/dev/tcp/$3/$4" >/dev/null 2>&1; }
# The control first: without it a refusal below could be a probe that never works.
reaches "$namespace" mail-engine-a-postfix-0 "$store" 2424 || fail "the transport cannot reach the store, which the policy allows"
image=$(kube -n "$namespace" get pod mail-engine-a-postfix-0 -o jsonpath='{.spec.containers[0].image}')
kube -n outside apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: probe}
spec:
  automountServiceAccountToken: false
  containers:
  - name: probe
    image: $image
    command: [sleep, "600"]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
kube -n outside wait --for=condition=Ready pod/probe --timeout=120s >/dev/null
reaches outside probe "$peer_address" 25 || fail "a pod without the engine's policy cannot reach the synthetic peer, so the next refusals would show nothing"
if reaches outside probe "$transport" "$PLAN_SMTP_PORT"; then fail "a pod outside the engine reached the transport"; fi
if reaches "$namespace" mail-engine-a-postfix-0 "$peer_address" 25; then fail "the transport reached an address outside the engine"; fi
if reaches "$namespace" mail-engine-a-postfix-0 "$node_address" 6443; then fail "the transport reached the node"; fi
note "PASS no Service has a port, nothing is published, and the chart's policy holds: a pod outside the engine cannot reach the transport, and the transport reaches neither the synthetic peer nor the node, while it does reach the store and a pod without the policy does reach the peer (E-20, on Helm)"
note "NOTE mail does not flow on Helm: the chart of piece 8a allows no name lookup and no route in or out, so the smoke cases ran on Compose only"
docker rm -fv "$node" >/dev/null
