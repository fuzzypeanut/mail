#!/usr/bin/env bash
# Signed Mail qualification on an isolated Compose installation, and on Restricted K3s with
# FP_MAIL_QUAL_K3S=1. Builds the platform and Mail from this checkout, signs and stages the package,
# delivers Mail's secret and egress profile through the deployment controller, and drives Chromium
# through the real Shell against a synthetic TLS mail server. Synthetic identities and mail only.
#
# Leaves persistent owner-dev, other projects and other containers untouched. Set FP_MAIL_QUAL_KEEP=1
# to keep the disposable installation for inspection; remove it with `qualify.sh down STATE_DIR`.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../../../.."
here=components/mail/tests/signed
project=fp-mail-qual
python_image=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
postgres_image=postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
browser_image=${FP_TEST_BROWSER_IMAGE:-fuzzypeanut-shell-browser:controlled-0004}
export FP_QUAL_TAG=${FP_MAIL_QUAL_TAG:-$(git rev-parse --short HEAD)}
export FP_DOCKER_GROUP
FP_DOCKER_GROUP=$(stat -c '%g' /var/run/docker.sock)
if [[ "${1:-}" == down ]]; then
    state=${2:?Supply the state directory}
else
    state=${FP_MAIL_QUAL_STATE:-$(mktemp -d /tmp/fp-mail-qual.XXXXXXXX)}
fi
export FP_SECRETS_DIR="$state/secrets"
evidence=${FP_MAIL_QUAL_EVIDENCE:-$state/evidence}
export FP_CONNECTED_ID=${FP_CONNECTED_ID:-$(printf '%064d' 0)}
dc() { docker compose -p "$project" -f components/deploy/compose.yaml -f components/deploy/owner-dev.compose.yaml -f "$here/compose.yaml" "$@"; }
operator() {
    local service=$1 database=$2
    shift 2
    dc run --no-deps --rm -T -v "$FP_SECRETS_DIR/operator:/bootstrap:ro" -e "FP_DATABASE_URL_FILE=/bootstrap/$database-url" "$service" "$@"
}
configure() {
    docker run --rm --network none -v "$FP_SECRETS_DIR:/owner" -v "$PWD/$here:/signed:ro" "$python_image" python -B /signed/configure.py "$@"
}
step() { printf '\n== %s\n' "$*"; }
pass() { printf 'PASS %s\n' "$*" | tee -a "$evidence/qualification.txt"; }
teardown() {
    docker rm -f "$project-k3s" >/dev/null 2>&1 || true
    docker network rm "$project-k3s" >/dev/null 2>&1 || true
    # Remove only workloads the controller created on this project's connected network.
    for container in $(docker ps -aq --filter "label=fuzzypeanut.io/execution" --filter "network=${project}_connected"); do
        docker rm -f "$container" >/dev/null
    done
    dc down --volumes --remove-orphans >/dev/null 2>&1 || true
    docker run --rm --network none -v "$state:/fixture" --entrypoint sh "$postgres_image" -ec 'find /fixture -mindepth 1 -delete'
    rmdir "$state"
}
if [[ "${1:-}" == down ]]; then teardown; exit 0; fi
if [[ "${FP_MAIL_QUAL_KEEP:-0}" != 1 ]]; then trap teardown EXIT; else echo "State: $state"; fi
mkdir -p "$evidence"

step "Build platform and Mail images ($FP_QUAL_TAG)"
for component in identity fp-auth authorization audit gateway deployment-controller; do
    docker build -q -t "fp-mail-qual-$component:$FP_QUAL_TAG" "components/$component" >/dev/null
done
docker build -q -f components/registry/Dockerfile -t "fp-mail-qual-registry:$FP_QUAL_TAG" . >/dev/null
docker build -q --build-arg "FP_GATEWAY_IMAGE=fp-mail-qual-gateway:$FP_QUAL_TAG" -f components/shell/Dockerfile \
    -t "fp-mail-qual-shell:$FP_QUAL_TAG" . >/dev/null
docker build -q -f components/mail/Dockerfile -t "fp-mail-qual-mail:$FP_QUAL_TAG" . >/dev/null
docker build -q -f components/mail/Web.Dockerfile -t "fp-mail-qual-mail-web:$FP_QUAL_TAG" . >/dev/null
mail_reference="docker.io/$(docker image inspect "fp-mail-qual-mail:$FP_QUAL_TAG" --format '{{index .RepoDigests 0}}')"
[[ "$mail_reference" == *@sha256:* ]]
echo "Mail image $mail_reference"

step "Bootstrap the isolated platform"
mkdir -p "$FP_SECRETS_DIR"
docker run --rm --network none -v "$FP_SECRETS_DIR:/owner" -v "$PWD/components/deploy/owner-dev-secrets.py:/generate.py:ro" \
    "$python_image" python /generate.py "$(id -u)" "$(id -g)"
# Same generator as owner-dev; this installation uses its own loopback ports.
docker run --rm --network none -v "$FP_SECRETS_DIR:/owner" "$python_image" python -c '
import json, os
from pathlib import Path
for role in ("app", "admin"):
    path = Path("/owner", role, "gateway.json")
    text = path.read_text().replace(":18443", ":28443").replace(":18444", ":28444")
    stat = path.stat(); path.write_text(text); os.chown(path, stat.st_uid, stat.st_gid)'
mkdir -p "$FP_SECRETS_DIR/application-inputs"
chmod 0750 "$FP_SECRETS_DIR/application-inputs"
configure mailserver
configure publisher
configure fixture-names
dc up -d --wait postgres
network="${project}_postgres"
docker run --rm --network "$network" --user 999:999 --entrypoint sh -v "$FP_SECRETS_DIR/operator:/bootstrap:ro" \
    -v "$PWD/components/deploy/helm/fuzzypeanut/provision-db.sh:/etc/fp/provision-db.sh:ro" "$postgres_image" -ec '
    export PGHOST=postgres PGSSLMODE=verify-full PGSSLROOTCERT=/bootstrap/ca.crt PGUSER=postgres PGPASSWORD="$(cat /bootstrap/admin-password)"
    for service in identity fp_auth authorization audit registry; do
        sh /etc/fp/provision-db.sh "$service" "/bootstrap/$service-migration-password" "/bootstrap/$service-runtime-password" >/dev/null
    done'
operator identity identity migrate
operator fp-auth fp_auth migrate
operator authorization authorization migrate
operator audit audit migrate
operator registry registry catalog migrate
for key in owner-app owner-admin owner-accounts fp.local.provider; do
    operator identity identity workload-key admit qualification "$key" "/bootstrap/$key.pub" >/dev/null
done
for key in owner-app owner-admin owner-delegate; do
    operator authorization authorization workload-key admit qualification "$key" "/bootstrap/$key.pub" >/dev/null
done
operator audit audit workload-key admit qualification owner-admin /bootstrap/owner-admin.pub >/dev/null
operator identity identity operator qualification add-provider fp_auth urn:fp:auth:local fp.local.provider >/dev/null
operator identity identity operator qualification enable-provider fp_auth >/dev/null
actor=$(operator identity identity operator qualification create-user 'Mail qualification owner')
dc run --no-deps --rm -T -v "$FP_SECRETS_DIR/operator:/bootstrap:ro" -v "$FP_SECRETS_DIR/credentials:/enrollment:ro" \
    -e FP_DATABASE_URL_FILE=/bootstrap/identity-url identity operator qualification bootstrap-enrollment "$actor" fp_auth /enrollment/enrollment-invitation >/dev/null
docker run --rm --network none -v "$FP_SECRETS_DIR/operator:/bootstrap" "$python_image" python -c '
import json, os, sys
from pathlib import Path
p = Path("/bootstrap"); actor = sys.argv[1]; org = "owner-development"
actions = [a for a in json.loads((p/"actions.json").read_text()) if a != "org.fuzzypeanut.calendar.read"]
entitlements = [dict(actorId=actor, action=a, effect="allow", resource=dict(organizationId=org,
    owner="fp.audit" if a == "platform.audit.read" else "fp.authorization",
    type="platform.audit" if a == "platform.audit.read" else "platform.organization",
    id="records" if a == "platform.audit.read" else org, capabilityVersion="1.0.0")) for a in actions]
(p/"policy.json").write_text(json.dumps(dict(organization={"allow": actions}, members={actor: {"scopes": {"allow": actions}}},
    groups={}, entitlements=entitlements)))
os.chown(p/"policy.json", int(sys.argv[2]), 999); (p/"policy.json").chmod(0o640)' "$actor" "$(id -u)"
operator authorization authorization install-policy qualification owner-development 0 /bootstrap/policy.json >/dev/null
admit_registry_keys() {
    local org=$1 key
    for key in owner-app owner-admin; do
        operator registry registry catalog controller-key admit-gateway "$key" "$org" default "/bootstrap/$key.pub" >/dev/null
    done
    operator registry registry catalog controller-key admit owner-controller "$org" default /bootstrap/owner-controller.pub >/dev/null
    operator registry registry catalog controller-key admit-activator owner-activator "$org" default /bootstrap/owner-activator.pub >/dev/null
}
admit_registry_keys owner-development
operator registry registry catalog controller-key admit-admin owner-registry owner-development default /bootstrap/owner-registry.pub >/dev/null
operator registry registry catalog trust 0 /bootstrap/publisher-trust.json >/dev/null
dc up -d --wait postgres identity fp-auth admin-auth authorization audit registry app admin activator mailserver
FP_CONNECTED_ID=$(docker network inspect "${project}_connected" --format '{{.Id}}')
mailnet=$(docker network inspect "${project}_mailnet" --format '{{.Id}}')
pass "isolated Compose platform bootstrapped from this checkout ($FP_QUAL_TAG) with its own project, ports and secrets"

step "Stage and verify the signed Mail package"
artifact=$(mktemp -d "$state/artifact.XXXXXX")
container=$(docker create --network none "fp-mail-qual-mail-web:$FP_QUAL_TAG" /unused)
docker cp "$container:/dist/main.js" "$artifact/main.js" >/dev/null
docker rm "$container" >/dev/null
docker save "fp-mail-qual-mail:$FP_QUAL_TAG" | docker run --rm -i --network none --user "$(id -u):$(id -g)" \
    -v "$FP_SECRETS_DIR/packages:/packages" --entrypoint tar "$postgres_image" --skip-old-files -xf - -C /packages \
    --strip-components=2 --no-same-owner blobs/sha256
docker run --rm --network none -v "$FP_SECRETS_DIR:/owner" -v "$artifact:/artifacts:ro" -v "$PWD/components/mail:/mail:ro" \
    -e FP_PUBLISHER_KEY=/owner/ca/publisher.key "$python_image" sh -ec '
    python -B /mail/package.py /owner "$1" /artifacts/main.js /owner/operator/publisher-trust.json 1.0.0-dev.2
    chown -R "$2:999" /owner/operator/mail-manifest.json /owner/operator/mail-approval.json /owner/packages
    chmod 0640 /owner/operator/mail-manifest.json /owner/operator/mail-approval.json' sh "$mail_reference" "$(id -u)"
candidate=$(operator registry registry catalog stage /bootstrap/mail-manifest.json /packages amd64 | jq -er .candidate)
echo "Candidate $candidate"
pass "Registry verified the publisher signature and staged OCI, frontend and contract bytes as $candidate"

step "Provision the Mail database"
configure database
docker run --rm --network "$network" --user 999:999 --entrypoint sh -v "$FP_SECRETS_DIR/operator:/bootstrap:ro" \
    -v "$PWD/components/deploy/helm/fuzzypeanut/provision-db.sh:/provision.sh:ro" "$postgres_image" -ec '
    export PGHOST=postgres PGSSLMODE=verify-full PGSSLROOTCERT=/bootstrap/ca.crt PGUSER=postgres PGPASSWORD="$(cat /bootstrap/admin-password)"
    sh /provision.sh mail /bootstrap/mail-migration-password /bootstrap/mail-runtime-password >/dev/null'
docker run --rm --network "$network" --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$FP_SECRETS_DIR/operator/mail-url:/bootstrap/url:ro" -v "$FP_SECRETS_DIR/operator/ca.crt:/bootstrap/ca.crt:ro" \
    -e FP_DATABASE_URL_FILE=/bootstrap/url "fp-mail-qual-mail:$FP_QUAL_TAG" migrate

# Install Mail for one organization on one adapter and print "FENCE HOST PRINCIPAL".
prepare_mail() {
    local org=$1 request=$2 target=$3 authorization=${4:-https://authorization:8443} generation fence principal owner host
    configure policy "$org" "$actor" org.fuzzypeanut.mail.mailbox
    operator authorization authorization install-policy qualification "$org" 0 "/bootstrap/policy-$org.json" >/dev/null
    admit_registry_keys "$org"
    generation=$(operator registry registry catalog approve "$org" "$candidate" amd64 0 /bootstrap/mail-approval.json | jq -er .generation)
    operator registry registry catalog intent "$org" "$candidate" amd64 "$generation" "$request" >"$state/intent-$org.json"
    fence=$(operator registry registry catalog prepare-execution "$org" "$request" /packages | jq -er .fence)
    local handoff_json
    handoff_json=$(handoff "$target" "$org" "$request" "$fence")
    principal=$(jq -er .workloadIdentities.api <<<"$handoff_json")
    owner=$(printf '%s' "$org/$request/$fence" | sha256sum | cut -c1-32)
    host="fp-$(printf '%s' "$owner/api" | sha256sum | cut -c1-32)"
    # The Gateway names the approved platform manifest (handoff 1.11), not the signed index reference.
    configure workload "$principal" "$host" "$candidate" "$(jq -er .workloads.api <<<"$handoff_json")" "$authorization"
    operator identity identity workload-key admit qualification "$principal" "/bootstrap/$principal.pub" >/dev/null
    echo "$fence $host $principal"
}
handoff() { dc exec -T controller /usr/local/bin/fp-deployment-controller inspect-handoff "$@"; }
reconcile() { dc exec -T controller /usr/local/bin/fp-deployment-controller reconcile-connected compose "$@" 2>&1; }

step "Install Mail through the controller on Compose"
dc up -d --wait --no-deps controller
org=mail-qual
request=mail-qual-dev2
prepare_mail "$org" "$request" compose >"$state/install-$org"
read -r fence host principal <"$state/install-$org"
jq -e '.workloadSecrets == {"api":["mail-credential-key"]} and .workloadEgress == {"api":["mail-destinations"]}' "$state/intent-$org.json" >/dev/null
pass "signed intent carries workloadSecrets and workloadEgress names from the manifest, with no values"
scope=$(dc exec -T controller /usr/local/bin/fp-deployment-controller application-scope "$org" org.fuzzypeanut.mail | tr -d '\r')
dc restart identity authorization app >/dev/null

expect_refusal() {
    local expected=$1 outcome
    if outcome=$(reconcile "$org" "$request" "$fence"); then echo "Expected $expected, reconcile succeeded" >&2; return 1; fi
    [[ "$outcome" == *"$expected"* ]] || { echo "Expected $expected, got: $outcome" >&2; return 1; }
    [[ -z "$(docker ps -aq --filter "name=^$host\$")" ]] || { echo "Workload exists after $expected" >&2; return 1; }
}
expect_refusal ADAPTER_CONFIGURATION
configure approvals "$mailnet" some-other-org
expect_refusal WORKLOAD_POLICY
configure approvals "$mailnet" "$org"
expect_refusal APPLICATION_INPUT_UNAVAILABLE
configure inputs "$scope" "$(id -u)" secret
expect_refusal APPLICATION_INPUT_UNAVAILABLE
configure inputs "$scope" "$(id -u)" egress
expect_refusal APPLICATION_INPUT_UNAVAILABLE
configure inputs "$scope" "$(id -u)" world
expect_refusal APPLICATION_INPUT_UNAVAILABLE
pass "controller refused to start Mail without an operator policy, without approval for this organization, with a missing secret or destination document, and with world-readable inputs"
configure inputs "$scope" "$(id -u)"
reconcile "$org" "$request" "$fence" | tail -1
inspection=$(docker inspect "$host")
jq -e --arg root "$FP_SECRETS_DIR/application-inputs/$scope" --arg mailnet "$mailnet" --arg connected "$FP_CONNECTED_ID" '.[0] as $c |
    ([$c.Mounts[] | select(.Destination | startswith("/run/fp/application/")) | {d: .Destination, s: .Source, rw: .RW}] | sort_by(.d)) ==
      [{d:"/run/fp/application/egress/mail-destinations.json", s:($root+"/egress.mail-destinations.json"), rw:false},
       {d:"/run/fp/application/secrets/mail-credential-key", s:($root+"/secret.mail-credential-key"), rw:false}]
    and ([$c.NetworkSettings.Networks[].NetworkID] | sort) == ([$mailnet, $connected] | sort)
    and $c.HostConfig.ReadonlyRootfs and $c.Config.User == "999:999"' <<<"$inspection" >/dev/null
key_value=$(od -An -tx1 "$FP_SECRETS_DIR/application-inputs/$scope/secret.mail-credential-key" | tr -d ' \n')
# Read whole, and not through a pipe: grep -q stops at the match, the writer fails on that, and pipefail would call it none.
controller_logs=$(dc logs --no-color controller activator 2>&1)
if grep -qF -- "$key_value" <<<"$controller_logs"; then echo "Secret value appeared in controller logs" >&2; exit 1; fi
if grep -rq "$key_value" "$state/intent-$org.json" "$FP_SECRETS_DIR/packages" "$FP_SECRETS_DIR/operator/mail-manifest.json"; then echo "Secret value in package or intent" >&2; exit 1; fi
pass "approved inputs mounted read-only at /run/fp/application, exactly the connected and approved egress networks attached, and the key absent from manifest, intent and controller logs"
for attempt in $(seq 1 30); do
    if dc exec -T activator /usr/local/bin/fp-deployment-controller activate-connected compose "$org" "$request" "$fence" >/dev/null 2>&1; then break; fi
    [[ "$attempt" == 30 ]] && { docker logs --tail 40 "$host"; exit 1; }
    sleep 1
done
pass "Mail passed fresh mTLS readiness and was activated through the signed lifecycle"

step "Seed synthetic mail"
smtp() {
    docker run --rm --network "${project}_mailnet" -v "$FP_SECRETS_DIR/development-ca.crt:/ca.crt:ro" -v "$PWD/$here:/signed:ro" \
        "$python_image" python -B /signed/mailbox.py "$@"
}
smtp seed
pass "seeded the synthetic Inbox over SMTPS"

step "Chromium through the signed Shell"
cp "$FP_SECRETS_DIR/credentials/enrollment-invitation" "$state/enrollment-invitation"
browser() {
    docker run --rm --network host --shm-size 512m --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -e MAIL_APP_ORIGIN=https://fp-app.localhost:28443 -e MAIL_ADMIN_ORIGIN=https://fp-admin.localhost:28444 \
        -e MAIL_ORGANIZATION="$1" -e MAIL_APP_ADDRESS="${MAIL_APP_ADDRESS:-}" -v "$state:/state" -v "$evidence:/evidence" \
        -v "$PWD/$here/browser.mjs:/fixture-test/mail.mjs:ro" --entrypoint node "$browser_image" /fixture-test/mail.mjs "$2" |
        tee -a "$evidence/qualification.txt"
}
browser "$org" enroll
browser owner-development denied
browser "$org" compose
smtp delivered "Signed qualification message"
pass "message delivered to the recipient mailbox over TLS IMAP"
docker restart "$host" >/dev/null
browser "$org" persisted
pass "Compose leg complete"

if [[ "${FP_MAIL_QUAL_K3S:-0}" == 1 ]]; then
    # shellcheck source=k3s.sh
    source "$here/k3s.sh"
    qualify_k3s
fi
echo 'PASS signed Mail qualification'
