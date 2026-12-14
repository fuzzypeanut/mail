# Sourced by qualify.sh after the Compose leg. Restricted K3s leg: the deployment controller and activator
# run as Pods, Mail runs in a Restricted connected namespace with operator-provisioned Secrets and egress
# policies, and the actual Shell is installed with Helm. The isolated Compose authorities (PostgreSQL,
# Registry, Identity, Authorization, fp_auth) and the synthetic mail server are reached through private
# Services. Nothing here touches other clusters or containers.
k3s_image=rancher/k3s@sha256:2074403abe1bded11ef3dde09d457e13be8e0b64c218b1c4f8269b4565cfbc65
helm_image=alpine/helm@sha256:a3b9d617c0c30a6c488cebb429c4ba83995a26dc2184599af5fd408a361b2e67
kube() { docker exec -i "$node" kubectl "$@"; }
ip_on() { docker inspect --format "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }
# A private Service in NAMESPACE named NAME that forwards PORT to a Compose container address.
bridge_service() {
    local namespace=$1 name=$2 address=$3 port=$4
    kube apply -f - >/dev/null <<MANIFEST
apiVersion: v1
kind: Service
metadata: {name: $name, namespace: $namespace}
spec:
  ports: [{port: $port, protocol: TCP}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: fixture-$name
  namespace: $namespace
  labels: {kubernetes.io/service-name: $name}
addressType: IPv4
ports: [{port: $port, protocol: TCP}]
endpoints: [{addresses: ["$address"]}]
MANIFEST
}
secret_from() {
    # secret_from NAMESPACE NAME KEY=FILE... (files relative to the installation secrets directory)
    local namespace=$1 name=$2
    shift 2
    docker run --rm --network none -v "$FP_SECRETS_DIR:/owner:ro" "$python_image" python -c '
import base64, json, sys
from pathlib import Path
namespace, name, *pairs = sys.argv[1:]
data = {key: base64.b64encode(Path("/owner", path).read_bytes()).decode() for key, path in (p.split("=", 1) for p in pairs)}
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": namespace}, "data": data}))' \
        "$namespace" "$name" "$@" | kube apply -f - >/dev/null
}
controller_pod() {
    # controller_pod NAME ARGS... runs one controller command with the agent's service account.
    local pod=$1 phase
    shift
    local args
    args=$(printf '"%s",' "$@")
    kube -n fp-control delete pod "$pod" --ignore-not-found >/dev/null
    kube create -f - >/dev/null <<MANIFEST
apiVersion: v1
kind: Pod
metadata: {name: $pod, namespace: fp-control}
spec:
  restartPolicy: Never
  serviceAccountName: controller
  securityContext: {runAsNonRoot: true, runAsUser: 999, runAsGroup: 999, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: controller
    image: $controller_ref
    imagePullPolicy: Never
    args: [${args%,}]
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    env:
    - {name: FP_WORKLOAD_NAMESPACE, value: fp-workloads}
    - {name: FP_CONNECTED_GATEWAY_NAMESPACE, value: fuzzypeanut-system}
    - {name: FP_KUBERNETES_APPLICATION_CONFIG, value: "$k3s_principal"}
    - {name: FP_APPLICATION_INPUT_POLICY, value: /trust/application-inputs.json}
    - {name: FP_REGISTRY_ORIGIN, value: https://registry:8443}
    - {name: FP_REGISTRY_CA_FILE, value: /trust/ca.crt}
    - {name: FP_CONTROLLER_ISSUER, value: owner-controller}
    - {name: FP_CONTROLLER_KEY_ID, value: default}
    - {name: FP_CONTROLLER_PRIVATE_KEY_FILE, value: /trust/controller.key}
    volumeMounts: [{name: trust, mountPath: /trust, readOnly: true}]
  volumes: [{name: trust, secret: {secretName: controller}}]
MANIFEST
    for _ in $(seq 1 90); do
        phase=$(kube -n fp-control get pod "$pod" -o jsonpath='{.status.phase}')
        case "$phase" in Succeeded|Failed) break ;; esac
        sleep 1
    done
    kube -n fp-control logs "$pod"
    [[ "$phase" == Succeeded ]]
}
k3s_reconcile() { controller_pod "$1" reconcile-connected kubernetes "$k3s_org" "$k3s_request" "$k3s_fence"; }
k3s_policy() {
    # k3s_policy ORG... writes the controller's approval file and refreshes its Secret.
    docker run --rm --network none -v "$FP_SECRETS_DIR:/owner" "$python_image" python -c '
import json, os, sys
from pathlib import Path
path = Path("/owner/controller/k3s-application-inputs.json")
path.write_text(json.dumps({"egressProfiles": {"mail-destinations": {}}, "approvals": [dict(organization=o, plugin="org.fuzzypeanut.mail",
    secretRefs=["mail-credential-key"], egressProfiles=["mail-destinations"]) for o in sys.argv[1:]]}))
os.chmod(path, 0o640)' "$@"
    secret_from fp-control controller controller.key=controller/controller.key ca.crt=development-ca.crt \
        application-inputs.json=controller/k3s-application-inputs.json
}

qualify_k3s() {
    step "Start the disposable Restricted K3s node"
    node="$project-k3s"
    docker network create "$node" >/dev/null
    docker run -d --privileged --name "$node" --network "$node" "$k3s_image" server \
        --disable traefik --disable servicelb --disable metrics-server >/dev/null
    for _ in $(seq 1 90); do kube get node -o name 2>/dev/null | grep -q '^node/' && break; sleep 1; done
    kube wait --for=condition=Ready nodes --all --timeout=120s >/dev/null
    for _ in $(seq 1 60); do kube -n kube-system get deployment coredns -o name >/dev/null 2>&1 && break; sleep 1; done
    kube -n kube-system rollout status deployment/coredns --timeout=120s >/dev/null
    for attached in postgres mailnet; do docker network connect "${project}_$attached" "$node"; done

    controller_ref="docker.io/library/fp-mail-qual-deployment-controller:$FP_QUAL_TAG"
    docker save "fp-mail-qual-deployment-controller:$FP_QUAL_TAG" "fp-mail-qual-mail:$FP_QUAL_TAG" "fp-mail-qual-shell:$FP_QUAL_TAG" |
        docker exec -i "$node" ctr -n k8s.io images import - >/dev/null
    # The node runs exactly the digest the Registry verified, under its signed reference.
    docker exec "$node" ctr -n k8s.io images tag "docker.io/library/fp-mail-qual-mail:$FP_QUAL_TAG" "docker.io/library/${mail_reference#docker.io/}" >/dev/null
    local shell_digest
    shell_digest=$(docker exec "$node" ctr -n k8s.io images list "name==docker.io/library/fp-mail-qual-shell:$FP_QUAL_TAG" | awk 'NR==2 {print $3}')
    docker exec "$node" ctr -n k8s.io images tag "docker.io/library/fp-mail-qual-shell:$FP_QUAL_TAG" "docker.io/library/fp-mail-qual-shell@$shell_digest" >/dev/null

    kube apply -f - >/dev/null <<'MANIFEST'
apiVersion: v1
kind: Namespace
metadata: {name: fp-control, labels: {pod-security.kubernetes.io/enforce: restricted}}
---
apiVersion: v1
kind: Namespace
metadata:
  name: fp-workloads
  labels: {pod-security.kubernetes.io/enforce: restricted, fuzzypeanut.io/connected-workloads: "true"}
---
apiVersion: v1
kind: Namespace
metadata: {name: fuzzypeanut-system, labels: {pod-security.kubernetes.io/enforce: restricted}}
---
# Private Services for the isolated Compose authorities and the synthetic mail server.
apiVersion: v1
kind: Namespace
metadata: {name: fp-fixture, labels: {pod-security.kubernetes.io/enforce: restricted}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: controller, namespace: fp-control}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: executor, namespace: fp-workloads}
rules:
- {apiGroups: [apps], resources: [deployments], verbs: [get, list, create, delete]}
- {apiGroups: [apps], resources: [replicasets], verbs: [get]}
- {apiGroups: [""], resources: [services], verbs: [get, list, create, delete]}
- {apiGroups: [""], resources: [pods], verbs: [list]}
- {apiGroups: [networking.k8s.io], resources: [networkpolicies], verbs: [get, list, create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: executor, namespace: fp-workloads}
subjects: [{kind: ServiceAccount, name: controller, namespace: fp-control}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: executor}
MANIFEST
    kube apply -f - >/dev/null <"components/deployment-controller/kubernetes/connected-admission.yaml"
    local agent=system:serviceaccount:fp-control:controller
    [[ "$(kube --as="$agent" -n fp-workloads auth can-i get secrets || true)" == no ]]
    [[ "$(kube --as="$agent" -n fp-workloads auth can-i create secrets || true)" == no ]]
    [[ "$(kube --as="$agent" -n fp-workloads auth can-i update networkpolicies || true)" == no ]]
    pass "K3s agent RBAC cannot read or create Secrets or change NetworkPolicies"

    local postgres_ip registry_ip identity_ip authorization_ip auth_ip mail_ip
    postgres_ip=$(ip_on "$project-postgres-1" "${project}_postgres")
    registry_ip=$(ip_on "$project-registry-1" "${project}_postgres")
    identity_ip=$(ip_on "$project-identity-1" "${project}_postgres")
    authorization_ip=$(ip_on "$project-authorization-1" "${project}_postgres")
    auth_ip=$(ip_on "$project-fp-auth-1" "${project}_postgres")
    mail_ip=$(ip_on "$project-mailserver-1" "${project}_mailnet")
    bridge_service fp-control registry "$registry_ip" 8443
    for entry in "registry:$registry_ip" "identity:$identity_ip" "authorization:$authorization_ip" "fp-auth:$auth_ip"; do
        bridge_service fuzzypeanut-system "${entry%%:*}" "${entry#*:}" 8443
    done
    bridge_service fp-fixture postgres "$postgres_ip" 5432
    bridge_service fp-fixture authorization "$authorization_ip" 8443
    kube apply -f - >/dev/null <<MANIFEST
apiVersion: v1
kind: Service
metadata: {name: mail, namespace: fp-fixture}
spec:
  ports: [{name: imaps, port: 3993, protocol: TCP}, {name: submission, port: 3465, protocol: TCP}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: fixture-mail
  namespace: fp-fixture
  labels: {kubernetes.io/service-name: mail}
addressType: IPv4
ports: [{name: imaps, port: 3993, protocol: TCP}, {name: submission, port: 3465, protocol: TCP}]
endpoints: [{addresses: ["$mail_ip"]}]
MANIFEST

    step "Install Mail for a second organization through the K3s controller"
    k3s_org=mail-k3s
    k3s_request=mail-k3s-dev2
    k3s_principal=unset
    k3s_policy
    # Inspect through the agent itself so the expected workload identity is the Kubernetes one.
    local generation fence
    configure policy "$k3s_org" "$actor" org.fuzzypeanut.mail.mailbox
    operator authorization authorization install-policy qualification "$k3s_org" 0 "/bootstrap/policy-$k3s_org.json" >/dev/null
    admit_registry_keys "$k3s_org"
    generation=$(operator registry registry catalog approve "$k3s_org" "$candidate" amd64 0 /bootstrap/mail-approval.json | jq -er .generation)
    operator registry registry catalog intent "$k3s_org" "$candidate" amd64 "$generation" "$k3s_request" >/dev/null
    k3s_fence=$(operator registry registry catalog prepare-execution "$k3s_org" "$k3s_request" /packages | jq -er .fence)
    controller_pod inspect inspect-handoff kubernetes "$k3s_org" "$k3s_request" "$k3s_fence" >"$state/k3s-handoff.json"
    k3s_principal=$(jq -er .workloadIdentities.api "$state/k3s-handoff.json")
    local owner hash
    owner=$(printf '%s' "$k3s_org/$k3s_request/$k3s_fence" | sha256sum | cut -c1-32)
    k3s_host="fp-$(printf '%s' "$owner/api" | sha256sum | cut -c1-32)"
    configure workload "$k3s_principal" "$k3s_host" "$candidate" "$mail_reference" \
        https://authorization.fp-fixture:8443 postgres.fp-fixture
    operator identity identity workload-key admit qualification "$k3s_principal" "/bootstrap/$k3s_principal.pub" >/dev/null
    dc restart identity authorization >/dev/null
    hash=${k3s_principal#fp.workload.}
    local credentials="workload-credentials/$k3s_principal"
    secret_from fp-workloads "fp-workload-${hash:0:48}" tls.crt="$credentials/tls.crt" tls.key="$credentials/tls.key" \
        gateway-ca.crt="$credentials/gateway-ca.crt" readiness.pk8="$credentials/readiness.pk8" application.json="$credentials/application.json"
    # Operator egress for this exact workload: DNS, PostgreSQL and Authorization only.
    kube apply -f - >/dev/null <<MANIFEST
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: fp-egress-${k3s_host#fp-}, namespace: fp-workloads}
spec:
  podSelector: {matchLabels: {fuzzypeanut.io/workload: $k3s_host}}
  policyTypes: [Egress]
  egress:
  - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}, podSelector: {matchLabels: {k8s-app: kube-dns}}}]
    ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
  - to: [{ipBlock: {cidr: $postgres_ip/32}}]
    ports: [{protocol: TCP, port: 5432}]
  - to: [{ipBlock: {cidr: $authorization_ip/32}}]
    ports: [{protocol: TCP, port: 8443}]
MANIFEST

    local outcome
    if outcome=$(k3s_reconcile refused 2>&1); then echo "Expected WORKLOAD_POLICY: $outcome" >&2; return 1; fi
    [[ "$outcome" == *WORKLOAD_POLICY* ]]
    [[ -z "$(kube -n fp-workloads get deployment "$k3s_host" -o name --ignore-not-found)" ]]
    k3s_policy "$k3s_org"
    k3s_reconcile unprovisioned | tail -1
    local reason=
    for _ in $(seq 1 40); do
        reason=$(kube -n fp-workloads get events --field-selector reason=FailedMount -o jsonpath='{.items[*].message}' 2>/dev/null)
        [[ "$reason" == *fp-application-* ]] && break
        sleep 1
    done
    [[ "$reason" == *fp-application-* ]] || { echo "Expected a FailedMount for the missing application Secret" >&2; return 1; }
    [[ "$(kube -n fp-workloads get pods -l "fuzzypeanut.io/workload=$k3s_host" -o jsonpath='{.items[0].status.containerStatuses[0].ready}')" != true ]]
    pass "K3s controller refused an unapproved organization and kubelet held the Pod while the application Secret was missing"

    local scope
    scope=$(docker exec "$project-controller-1" /usr/local/bin/fp-deployment-controller application-scope "$k3s_org" org.fuzzypeanut.mail)
    configure inputs "$scope" "$(id -u)" host=mail.fp-fixture
    secret_from fp-workloads "$scope" "secret.mail-credential-key=application-inputs/$scope/secret.mail-credential-key" \
        "egress.mail-destinations.json=application-inputs/$scope/egress.mail-destinations.json"
    # The operator's policy for the approved profile: the synthetic mail server's IMAPS and SMTPS only.
    kube apply -f - >/dev/null <<MANIFEST
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: fp-egress-profile-mail-destinations, namespace: fp-workloads}
spec:
  podSelector: {matchLabels: {egress.fuzzypeanut.io/mail-destinations: approved}}
  policyTypes: [Egress]
  egress:
  - to: [{ipBlock: {cidr: $mail_ip/32}}]
    ports: [{protocol: TCP, port: 3993}, {protocol: TCP, port: 3465}]
MANIFEST
    if kube apply -f - >/dev/null 2>"$state/profile-denied" <<MANIFEST
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: fp-egress-profile-wide-open, namespace: fp-workloads}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress: [{}]
MANIFEST
    then echo "Admission accepted a profile policy without its label and ports" >&2; return 1; fi
    kube -n fp-workloads rollout status "deployment/$k3s_host" --timeout=180s >/dev/null
    k3s_reconcile running | tail -1
    local pod spec
    pod=$(kube -n fp-workloads get pods -l "fuzzypeanut.io/workload=$k3s_host" -o jsonpath='{.items[0].metadata.name}')
    spec=$(kube -n fp-workloads get pod "$pod" -o json)
    jq -e --arg scope "$scope" '.metadata.labels["egress.fuzzypeanut.io/mail-destinations"] == "approved"
        and ([.spec.volumes[] | select(.name == "application-inputs") | .secret] == [{secretName: $scope, defaultMode: 288,
             items: [{key: "secret.mail-credential-key", path: "secrets/mail-credential-key"},
                     {key: "egress.mail-destinations.json", path: "egress/mail-destinations.json"}]}])
        and ([.spec.containers[0].volumeMounts[] | select(.name == "application-inputs")] == [{name: "application-inputs", mountPath: "/run/fp/application", readOnly: true}])
        and .spec.automountServiceAccountToken == false' <<<"$spec" >/dev/null
    pass "K3s Pod received the application Secret read-only at /run/fp/application (mode 0440) and the approved egress profile label"

    step "Activate through the K3s activator"
    secret_from fuzzypeanut-system activator activator.key=activator/activator.key controller.key=activator/controller.key \
        ca.crt=development-ca.crt client.pem=activator/client.pem
    kube -n fuzzypeanut-system delete pod activator --ignore-not-found >/dev/null
    kube create -f - >/dev/null <<MANIFEST
apiVersion: v1
kind: Pod
metadata: {name: activator, namespace: fuzzypeanut-system, labels: {fuzzypeanut.io/component: activator}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 999, runAsGroup: 999, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: activator
    image: $controller_ref
    imagePullPolicy: Never
    args: [activate-connected, kubernetes, $k3s_org, $k3s_request, $k3s_fence]
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    env:
    - {name: FP_WORKLOAD_NAMESPACE, value: fp-workloads}
    - {name: FP_REGISTRY_ORIGIN, value: https://registry:8443}
    - {name: FP_REGISTRY_CA_FILE, value: /trust/ca.crt}
    - {name: FP_IDENTITY_ORIGIN, value: https://identity:8443}
    - {name: FP_IDENTITY_CA_FILE, value: /trust/ca.crt}
    - {name: FP_CONTROLLER_ISSUER, value: owner-controller}
    - {name: FP_CONTROLLER_KEY_ID, value: default}
    - {name: FP_CONTROLLER_PRIVATE_KEY_FILE, value: /trust/controller.key}
    - {name: FP_ACTIVATION_ISSUER, value: owner-activator}
    - {name: FP_ACTIVATION_KEY_ID, value: default}
    - {name: FP_ACTIVATION_PRIVATE_KEY_FILE, value: /trust/activator.key}
    - {name: FP_CONNECTED_PROBE_CA_FILE, value: /trust/ca.crt}
    - {name: FP_CONNECTED_PROBE_IDENTITY_FILE, value: /trust/client.pem}
    volumeMounts: [{name: trust, mountPath: /trust, readOnly: true}]
  volumes: [{name: trust, secret: {secretName: activator}}]
MANIFEST
    local phase
    for _ in $(seq 1 60); do
        phase=$(kube -n fuzzypeanut-system get pod activator -o jsonpath='{.status.phase}')
        case "$phase" in Succeeded|Failed) break ;; esac
        sleep 1
    done
    kube -n fuzzypeanut-system logs activator
    [[ "$phase" == Succeeded ]] || { kube -n fp-workloads logs "deployment/$k3s_host" | tail -20; return 1; }
    pass "K3s Mail passed workload-bound mTLS readiness and was activated"

    step "Install the Shell with Helm"
    local digest
    digest=$(jq -er '.frontend.assets[0].digest' "$FP_SECRETS_DIR/operator/mail-manifest.json")
    docker exec "$node" mkdir -p /var/lib/fp-frontend
    docker cp "$FP_SECRETS_DIR/packages/${digest#sha256:}" "$node:/var/lib/fp-frontend/${digest#sha256:}"
    docker exec "$node" sh -c 'chmod 0755 /var/lib/fp-frontend && chmod 0444 /var/lib/fp-frontend/*'
    docker run --rm --network none -v "$FP_SECRETS_DIR:/owner" "$python_image" python -c '
import json, os, sys
from pathlib import Path
config = json.loads(Path("/owner/app/gateway.json").read_text())
config["publicOrigin"] = "https://fp-app.localhost:29443"
principal, host = sys.argv[1:]
config["workloads"] = {principal: {**config["workloads"][principal], "origin": f"https://{host}.fp-workloads.svc.cluster.local:8080"}}
path = Path("/owner/app/k3s-gateway.json"); path.write_text(json.dumps(config)); os.chmod(path, 0o640)' "$k3s_principal" "$k3s_host"
    secret_from fuzzypeanut-system shell-runtime gateway.json=app/k3s-gateway.json ca.crt=app/ca.crt tls.crt=app/tls.crt \
        tls.key=app/tls.key owner-app.key=app/owner-app.key client.pem=app/client.pem
    kube apply -f - >/dev/null <<'MANIFEST'
apiVersion: v1
kind: PersistentVolume
metadata: {name: fp-mail-qual-frontend}
spec:
  capacity: {storage: 16Mi}
  accessModes: [ReadOnlyMany]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  hostPath: {path: /var/lib/fp-frontend, type: Directory}
  claimRef: {namespace: fuzzypeanut-system, name: frontend}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: frontend, namespace: fuzzypeanut-system}
spec:
  accessModes: [ReadOnlyMany]
  storageClassName: ""
  volumeName: fp-mail-qual-frontend
  resources: {requests: {storage: 16Mi}}
MANIFEST
    cat >"$state/shell-values.yaml" <<YAML
image: docker.io/library/fp-mail-qual-shell@$shell_digest
runtimeSecret: shell-runtime
frontendArtifactsClaim: frontend
egress:
  - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}, podSelector: {matchLabels: {k8s-app: kube-dns}}}]
    ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
  - to: [{ipBlock: {cidr: $identity_ip/32}}, {ipBlock: {cidr: $registry_ip/32}}, {ipBlock: {cidr: $authorization_ip/32}}, {ipBlock: {cidr: $auth_ip/32}}]
    ports: [{protocol: TCP, port: 8443}]
  - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: fp-workloads}}, podSelector: {matchLabels: {fuzzypeanut.io/workload: $k3s_host}}}]
    ports: [{protocol: TCP, port: 8080}]
YAML
    docker exec "$node" cat /etc/rancher/k3s/k3s.yaml >"$state/kubeconfig"
    docker run --rm --network "container:$node" -v "$state:/fixture:ro" -v "$PWD/components/deploy/helm/shell:/chart:ro" "$helm_image" \
        upgrade --install qualification-shell /chart -n fuzzypeanut-system --kubeconfig /fixture/kubeconfig -f /fixture/shell-values.yaml \
        --wait --timeout 180s >/dev/null
    local node_ip
    node_ip=$(ip_on "$node" "$node")
    docker exec -d "$node" kubectl -n fuzzypeanut-system port-forward --address "$node_ip" service/qualification-shell 29443:8443
    sleep 3
    pass "actual Shell installed with Helm on Restricted K3s at a digest-pinned image with the Registry-verified Mail module"

    step "Chromium through the Helm Shell"
    cp "$state/session-28443.json" "$state/session-29443.json"
    k3s_browser() {
        docker run --rm --network "$node" --shm-size 512m --user "$(id -u):$(id -g)" -e HOME=/tmp \
            -e MAIL_APP_ORIGIN=https://fp-app.localhost:29443 -e MAIL_ORGANIZATION="$k3s_org" -e MAIL_APP_ADDRESS="$node_ip" \
            -e MAIL_SUBJECT="K3s qualification message" -v "$state:/state" -v "$evidence:/evidence" \
            -v "$PWD/$here/browser.mjs:/fixture-test/mail.mjs:ro" --entrypoint node "$browser_image" /fixture-test/mail.mjs "$1" |
            tee -a "$evidence/qualification.txt"
    }
    k3s_browser compose
    smtp delivered "K3s qualification message"
    pass "K3s Mail delivered the message to the recipient mailbox over TLS"
    kube -n fp-workloads delete pod "$pod" --wait=true >/dev/null
    kube -n fp-workloads rollout status "deployment/$k3s_host" --timeout=180s >/dev/null
    for _ in $(seq 1 30); do
        [[ "$(kube -n fp-workloads get pods -l "fuzzypeanut.io/workload=$k3s_host" -o jsonpath='{.items[0].status.containerStatuses[0].ready}')" == true ]] && break
        sleep 1
    done
    k3s_browser persisted
    pass "K3s leg complete"
}
