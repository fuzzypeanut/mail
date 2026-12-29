#!/usr/bin/env bash
# PRD 0067 on an installed platform: Mail, built from this checkout, signed, fetched, verified, admitted, provisioned and
# activated by the platform's own installer (tools/installer/suite.sh) at the commit pinned in compat/suite.json, behind
# that platform's real Registry, controller, Identity, Authorization, Audit, Gateways and Shells. Chromium drives the
# settings pages, the diagnosis and the check of a sender (tests/installed-settings.mjs), and what Audit recorded is
# compared with what was answered.
#
#   bash tests/installed.sh
#
# A disposable installation under names of its own: Compose project fp-mail-installed, loopback ports 28543 and 28544 and
# the subnets 198.18.150.0/24 to 198.18.157.0/24. It removes what it created and nothing else, and refuses to start if a
# container of that project exists. FP_INSTALLED_KEEP=1 keeps the installation and its directory; FP_INSTALLED_TAG names
# images that exist already, and FP_EVIDENCE takes the screenshots.
# One change to the platform's installer: it installs only Mail, not all seven applications. The images are built with
# the ordinary Docker builder, so it needs no BuildKit.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mail=$PWD
suite() { sed -n "s/.*\"$1\": \"\([^\"]*\)\".*/\1/p" compat/suite.json | head -1; }
commit=$(suite commit)
work=$(mktemp -d "${TMPDIR:-/tmp}/fp-mail-installed.XXXXXXXX")
state=$work/state evidence=${FP_EVIDENCE:-$work/evidence} platform=$work/platform
mkdir -p "$state" "$evidence"
export FP_PROJECT=fp-mail-installed FP_HOME=$work/home FP_APP_PORT=28543 FP_ADMIN_PORT=28544 FP_ORGANIZATION=household
export FP_SUITE_TAG=${FP_INSTALLED_TAG:-installed-$(basename "$work" | cut -d . -f 2 | tr '[:upper:]' '[:lower:]')}
export FP_COMPONENT_DIR_MAIL=$mail XDG_CACHE_HOME=$work/cache FP_COMPOSE_OVERRIDE=$work/subnets.yaml
export FP_MAIL_SUBNET=198.18.155.0/24 FP_CALENDAR_SUBNET=198.18.156.0/24 FP_FILES_EXTERNAL_SUBNET=198.18.157.0/24
server=$FP_PROJECT-mailserver browser_image=$FP_PROJECT-browser:$FP_SUITE_TAG
step() { printf '\n== %s\n' "$*"; }
[[ -z $(docker ps -aq --filter "label=com.docker.compose.project=$FP_PROJECT") ]] ||
    { echo "Containers of $FP_PROJECT exist already. Remove that installation first." >&2; exit 1; }
built=()
cleanup() {
    local status=$? container
    if [[ $status != 0 ]]; then
        for container in $(docker ps -aq --filter "label=com.docker.compose.project=$FP_PROJECT") \
                         $(docker ps -aq --filter label=fuzzypeanut.io/execution --filter "network=${FP_PROJECT}_connected"); do
            echo "== $(docker inspect --format '{{.Name}} {{.State.Status}}' "$container")"
            docker logs --tail 25 "$container" 2>&1 || true
        done
    fi
    if [[ "${FP_INSTALLED_KEEP:-0}" == 1 ]]; then echo "Kept: $work"; return; fi
    docker rm -fv "$server" >/dev/null 2>&1 || true
    [[ ! -f "$FP_HOME/settings" ]] || bash "$platform/tools/installer/suite.sh" remove --delete-data || true
    if ((${#built[@]})); then docker image rm --no-prune "${built[@]}" >/dev/null 2>&1 || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT

step "Platform $commit"
# Containers of the installation read files of the checkout as other users.
(
    umask 022
    git init -q "$platform"
    git -C "$platform" fetch -q --depth 1 "$(suite repository)" "$commit"
    git -C "$platform" -c advice.detachedHead=false checkout -q FETCH_HEAD
)
sed -i 's/^apps=(contacts .*)$/apps=(mail)/' "$platform/tools/installer/suite.sh"
grep -qx 'apps=(mail)' "$platform/tools/installer/suite.sh"
cat >"$FP_COMPOSE_OVERRIDE" <<'YAML'
networks:
  ingress: {ipam: {config: [{subnet: 198.18.150.0/24}]}}
  sources: {ipam: {config: [{subnet: 198.18.151.0/24}]}}
  connected: {ipam: {config: [{subnet: 198.18.152.0/24}]}}
  postgres: {ipam: {config: [{subnet: 198.18.153.0/24}]}}
  storage: {ipam: {config: [{subnet: 198.18.154.0/24}]}}
YAML
cd "$platform"
# shellcheck source=/dev/null
source tools/installer/components.sh
# Without BuildKit, a build fails if another run on this host removes an image that it takes from the cache. Then try again.
image() {
    local tag=$1 attempt
    shift
    for attempt in 1 2 3 4; do
        if docker build -q -t "$tag" "$@" >/dev/null; then built+=("$tag"); return; fi
        echo "NOTE building $tag failed (attempt $attempt)"
    done
    return 1
}
build() {
    local tag=$1 dockerfile=$2 context=$3
    shift 3
    docker image inspect "$tag" >/dev/null 2>&1 && return
    awk '{print} /^FROM .* AS .*$/ {print "ENV CARGO_BUILD_JOBS=4"}' "$dockerfile" >"$work/Dockerfile"
    image "$tag" "$@" -f "$work/Dockerfile" "$context"
}
auth=$(component_source fp-auth)
build "fuzzypeanut-fp-auth:$FP_SUITE_TAG" "$auth/Dockerfile" "$auth"
for component in identity authorization audit gateway deployment-controller; do
    build "fuzzypeanut-$component:$FP_SUITE_TAG" "components/$component/Dockerfile" "components/$component"
done
build "fuzzypeanut-registry:$FP_SUITE_TAG" components/registry/Dockerfile .
build "fuzzypeanut-shell:$FP_SUITE_TAG" components/shell/Dockerfile . --build-arg "FP_GATEWAY_IMAGE=fuzzypeanut-gateway:$FP_SUITE_TAG"
build "$browser_image" components/shell/tests/Dockerfile components/shell
image "fuzzypeanut-mail:$FP_SUITE_TAG" "$mail"
image "fuzzypeanut-mail-web:$FP_SUITE_TAG" -f "$mail/Web.Dockerfile" "$mail"
echo "PASS built the platform at $commit and Mail from this checkout"

step "Installation"
installer=tools/installer/suite.sh
python_image=$(sed -n 's/^python_image=//p' "$installer")
# shellcheck source=/dev/null
source "$mail/tests/withhold.sh"
run_withheld "$work/install.out" bash "$installer" install
install -m 0600 "$FP_HOME/runtime/credentials/enrollment-invitation" "$state/enrollment-invitation"
echo "PASS the platform's installer signed Mail, and the Registry verified, admitted and activated it"

# A disposable mail server on Mail's egress network, approved as an operator does.
mkdir -m 0755 "$work/mailserver"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$work/mailserver:/out" -w /out "$python_image" sh -ec '
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=installed-mail-ca -keyout ca.key -out ca.crt 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=mail -keyout tls.key -out tls.csr 2>/dev/null
    printf "subjectAltName=DNS:mail\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n" >tls.ext
    openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile tls.ext -out tls.crt 2>/dev/null
    openssl pkcs12 -export -in tls.crt -inkey tls.key -name greenmail -passout pass:installed -out mail.p12
    chmod 0644 mail.p12'
FP_TEST_MAIL_PASSWORD="mail-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
export FP_TEST_MAIL_PASSWORD
docker run -d --name "$server" --network "${FP_PROJECT}_mail" --network-alias mail --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges --memory 512m -v "$work/mailserver/mail.p12:/certs/mail.p12:ro" -e JAVA_OPTS=-Xmx256m \
    -e GREENMAIL_OPTS="-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users.login=email -Dgreenmail.users=alice:$FP_TEST_MAIL_PASSWORD@example.test -Dgreenmail.tls.keystore.file=/certs/mail.p12 -Dgreenmail.tls.keystore.password=installed" \
    greenmail/standalone@sha256:d556b8c7df01ba04a0e0f67dacab2c5f75a61207a51774e0654c179b83a671e1 >/dev/null
jq -n --rawfile ca "$work/mailserver/ca.crt" '{servers: [{id: "household", name: "Household mail", ca: $ca, domains: ["example.test"],
    imap: {host: "mail", port: 3993, security: "tls"}, smtp: {host: "mail", port: 3465, security: "tls"}}]}' >"$work/servers.json"
bash "$installer" mail-servers "$work/servers.json"

# shellcheck source=/dev/null
source tools/installer/tests/browser.sh
browser() {
    browser_app_port=$FP_APP_PORT browser_admin_port=$FP_ADMIN_PORT browser_run -e FP_APP_ORIGIN="https://fp-app.localhost:$FP_APP_PORT" \
        -e FP_ADMIN_ORIGIN="https://fp-admin.localhost:$FP_ADMIN_PORT" -e FP_ORGANIZATION -e FP_TEST_MAIL_PASSWORD \
        -v "$state:/state" -v "$evidence:/evidence" -v "$mail/tests/installed-settings.mjs:/fixture-test/test.mjs:ro" -- /fixture-test/test.mjs "$1"
}
container() { docker ps -aq --filter "label=com.docker.compose.project=$FP_PROJECT" --filter "label=com.docker.compose.service=$1" --filter label=com.docker.compose.oneoff=False; }
sql() { docker exec "$(container postgres)" sh -c 'PGPASSWORD="$(cat /run/fp/admin-password)" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d "$0" -Atc "$1"' "$1" "$2"; }
# The organization's policy changed by FILTER, installed as an operator does.
policy() {
    local revision
    revision=$(sql fp_authorization "SELECT revision FROM organization_policy WHERE organization_id='$FP_ORGANIZATION'")
    sql fp_authorization "SELECT snapshot FROM organization_policy WHERE organization_id='$FP_ORGANIZATION'" | jq "$1" >"$work/policy.json"
    chmod 0644 "$work/policy.json"
    docker run --rm --network "container:$(container authorization)" --user 999:999 -v "$FP_HOME/runtime/operator:/bootstrap:ro" \
        -v "$work/policy.json:/policy.json:ro" -e FP_DATABASE_URL_FILE=/bootstrap/authorization-url "fuzzypeanut-authorization:$FP_SUITE_TAG" \
        install-policy installer "$FP_ORGANIZATION" "$revision" /policy.json >/dev/null
}
# Every answered view has one record in Audit, of this administrator and this member, and nothing else has one.
recorded() {
    local got expected
    got=$(sql fp_audit "SELECT count(*), count(DISTINCT payload->>'actorId'), count(DISTINCT payload->>'target'), count(*) FILTER (WHERE payload->>'target'='$(jq -r .member "$state/people.json")'
        AND payload->>'actorId'='$(jq -r .actorId "$state/people.json")' AND payload->>'applicationId'='org.fuzzypeanut.mail' AND payload->>'outcome'='success')
        FROM audit_record WHERE payload->>'action'='settings.diagnosis'")
    expected=$(cat "$state/answered.json")
    [[ "$got" == "$expected|1|1|$expected" ]] || { echo "FAIL $1: Audit holds $got, $expected views were answered" >&2; exit 1; }
    ! sql fp_audit "SELECT payload FROM audit_record WHERE payload->>'action'='settings.diagnosis'" | grep -E 'server\.test|personal\.test|example\.test' ||
        { echo "FAIL $1: a record holds what was asked" >&2; exit 1; }
    echo "PASS $1: Audit holds exactly the $expected answered views, without what was asked"
}

step "Settings pages, diagnosis and the check of a sender"
browser members
browser levels
browser diagnose
recorded 'after the diagnosis, the checks and the refused requests'
diagnose=$(sql fp_authorization "SELECT jsonb_path_query_array(snapshot::jsonb, '\$.entitlements[*] ? (@.action == \"platform.settings.diagnose\")') FROM organization_policy WHERE organization_id='$FP_ORGANIZATION'")
[[ $(jq length <<<"$diagnose") == 1 ]]
policy '.entitlements |= map(select(.action != "platform.settings.diagnose"))'
browser denied
recorded 'without the permission'
policy ".entitlements += $diagnose"
docker stop "$(container audit)" >/dev/null
browser outage
docker start "$(container audit)" >/dev/null
for _ in $(seq 60); do
    docker run --rm --network "${FP_PROJECT}_postgres" -v "$FP_HOME/runtime/operator/ca.crt:/ca.crt:ro" "$python_image" python -I -c \
        'import ssl, urllib.request as r; r.urlopen("https://audit:8443/health/ready", context=ssl.create_default_context(cafile="/ca.crt"), timeout=3)' 2>/dev/null && break
    sleep 1
done
recorded 'after Audit was stopped'
browser again
recorded 'after Audit ran again'
browser seen

# Platform PRD 0066 S-6. A second organization, in which only the administrator is a member and Mail is not installed, made with
# Authorization's own command. Nothing may follow that expects one organization.
sql fp_authorization "SELECT snapshot FROM organization_policy WHERE organization_id='$FP_ORGANIZATION'" |
    jq --arg first "$FP_ORGANIZATION" --arg member "$(jq -r .member "$state/people.json")" '
        def plain: map(select(startswith("platform.settings.") | not));
        walk(if . == $first then "second" else . end) | del(.members[$member])
        | .organization.allow |= plain | .members |= map_values(.scopes.allow |= ((. // []) | plain))
        | .entitlements |= map(select((.actorId // "") != $member and (.action | startswith("platform.settings.") | not)))' >"$work/policy.json"
chmod 0644 "$work/policy.json"
docker run --rm --network "container:$(container authorization)" --user 999:999 -v "$FP_HOME/runtime/operator:/bootstrap:ro" \
    -v "$work/policy.json:/policy.json:ro" -e FP_DATABASE_URL_FILE=/bootstrap/authorization-url "fuzzypeanut-authorization:$FP_SUITE_TAG" \
    install-policy installer second 0 /policy.json >/dev/null
browser pages
printf '\nMail and the platform at %s passed the installed settings check.\n' "$commit"
