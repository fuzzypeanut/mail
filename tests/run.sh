#!/usr/bin/env bash
# Disposable Mail verification: real Authorization, PostgreSQL over TLS, a real TLS IMAP/SMTP server
# (GreenMail, test-only) and a TLS relay that can cut a submission after DATA. Synthetic data only.
# Run it through tests/compat.sh, which fetches the platform pinned in compat/suite.json (FP_PLATFORM_DIR:
# Authorization, the PostgreSQL deployment, the design system and the Shell's browser fixture) and builds the images.
set -euo pipefail
cd "$(dirname "$0")/.."
platform=$(cd "${FP_PLATFORM_DIR:?Set FP_PLATFORM_DIR to a platform checkout, or run bash tests/compat.sh}" && pwd)
root=$(mktemp -d "${TMPDIR:-/tmp}/fp-mail-test.XXXXXXXX")
project="fp-mail-$(basename "$root" | cut -d . -f 2 | tr '[:upper:]' '[:lower:]')"
export FP_SECRETS_DIR="$root"
postgres=postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
python=python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
greenmail=greenmail/standalone@sha256:d556b8c7df01ba04a0e0f67dacab2c5f75a61207a51774e0654c179b83a671e1
dovecot=dovecot/dovecot@sha256:3fe299453447826694a42f7bb04b8ea12bc36bbc353fac154df05a0e7d6eaf48
authorization=${FP_TEST_AUTHORIZATION_IMAGE:?Set FP_TEST_AUTHORIZATION_IMAGE, or run bash tests/compat.sh}
# FP_TEST_MAIL_UNIT_IMAGE: the Dockerfile's test target, for the tests that need this PostgreSQL. The service suite only.
mail=${FP_TEST_MAIL_IMAGE:?Set FP_TEST_MAIL_IMAGE, or run bash tests/compat.sh}
phases=${FP_TEST_PHASES:-all}
# The provider the suite runs against: greenmail (default), or engine-a, the pinned Postfix, Dovecot and Rspamd of PRD 0093
# with hosted mailboxes (E-11; bash tests/compat.sh pinned hosted). FP_TEST_RENDERER is then Mail's unit-test binary.
provider=${FP_TEST_PROVIDER:-greenmail}
case "$provider/${FP_TEST_SUITE:-api}" in greenmail/*) ;; engine-a/api) : "${FP_TEST_RENDERER:?Set FP_TEST_RENDERER, or run bash tests/compat.sh pinned hosted}" ;;
    *) echo "FAIL no suite ${FP_TEST_SUITE:-api} with the provider $provider" >&2; exit 2 ;; esac
tests="$PWD/tests"
network="${project}_postgres"
# FP_TEST_SUBNET: the addresses of the suite's network, for a machine whose default pools are used up.
subnet=()
if [ -n "${FP_TEST_SUBNET:-}" ]; then
    printf '{"networks": {"postgres": {"ipam": {"config": [{"subnet": "%s"}]}}}}\n' "$FP_TEST_SUBNET" >"$root/subnet.yaml"
    subnet=(-f "$root/subnet.yaml")
fi
compose() { docker compose -p "$project" -f "$platform/components/deploy/compose.yaml" -f "$platform/components/deploy/tests/compose.test.yaml" "${subnet[@]}" "$@"; }
engine() { ENGINE_A_ID="mail-engine-a-test-suite${project##*-}" ENGINE_A_STATE="$root/engine/state" ENGINE_A_REVISION="$root/engine/rendered" \
    ENGINE_A_SENDERS="$PWD/tests/engine-a/suite-senders.txt" ENGINE_A_TLS="$root/engine/tls" bash tests/engine-a/harness.sh "$@"; }
as_runtime() { compose exec -T postgres sh -ec 'PGPASSWORD="$(cat /fixture/second-runtime)" psql -X -Atq -U fp_mail_r -d "${1:-fp_mail}" -v ON_ERROR_STOP=1' sh "$@"; }
as_owner() { compose exec -T postgres sh -ec 'PGPASSWORD="$(cat /fixture/second-migration)" psql -X -Atq -U fp_mail_m -d fp_mail -v ON_ERROR_STOP=1'; }
# Authorization's own database, as its migration role: only to make its policy unreadable for a while (PRD 0067).
as_authority() { compose exec -T postgres sh -ec 'PGPASSWORD="$(cat /fixture/first-migration)" psql -X -Atq -U fp_authorization_migration -d fp_authorization -v ON_ERROR_STOP=1'; }
cleanup() {
    docker rm -f "$project-browser" "$project-mail" "$project-parts" "$project-replica" "$project-authorization" "$project-server" "$project-relay" "$project-host" "$project-dovecot" "$project-identity" >/dev/null 2>&1 || true
    if [ -d "$root/engine/state" ]; then engine down || true; fi
    compose down --volumes >/dev/null 2>&1 || true
    docker run --rm --network none -v "$root:/fixture" --entrypoint sh "$postgres" -ec 'find /fixture -mindepth 1 -delete'
    rmdir "$root"
}
trap cleanup EXIT
docker run --rm --network none -v "$root:/fixtures" -v "$platform/components/deploy/tests:/tests:ro" \
    --entrypoint sh "$postgres" /tests/make-fixtures.sh
# Server certificates for the test mail server and relay, signed by the disposable fixture CA.
docker run --rm --network none -v "$root:/fixtures" --entrypoint sh "$postgres" -ec '
    umask 077; mkdir -p /fixtures/mailserver
    for name in mail relay dovecot identity engine services; do
        openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout /fixtures/mailserver/$name.key -out /fixtures/mailserver/$name.csr 2>/dev/null
        # The relay answers to three names, which Mail treats as three SMTP hosts.
        printf "subjectAltName=DNS:%s,DNS:%s2,DNS:%s3\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n" "$name" "$name" "$name" > /fixtures/mailserver/$name.ext
        # The store and the transport of Engine A: Mail reaches the store by the name mail.
        [ $name != engine ] || sed -i "1s/.*/subjectAltName=DNS:mail,DNS:dovecot,DNS:postfix/" /fixtures/mailserver/$name.ext
        openssl x509 -req -in /fixtures/mailserver/$name.csr -CA /fixtures/ca/cert -CAkey /fixtures/ca/key -CAcreateserial -days 2 \
            -extfile /fixtures/mailserver/$name.ext -out /fixtures/mailserver/$name.crt 2>/dev/null
    done
    openssl pkcs12 -export -in /fixtures/mailserver/mail.crt -inkey /fixtures/mailserver/mail.key -name greenmail \
        -passout pass:fixture-keystore -out /fixtures/mailserver/mail.p12
    cp /fixtures/ca/cert /fixtures/mailserver/ca.crt
    chmod 0644 /fixtures/mailserver/*; chmod 0755 /fixtures/mailserver
    openssl rand 32 > /fixtures/client/mail-credential.key; chown 999:999 /fixtures/client/mail-credential.key'
fixture() {
    docker run --rm --network "$network" --user 999:999 -v "$root/client:/fixture" -v "$root/mailserver:/mailserver:ro" \
        -v "$tests:/tests:ro" -e FP_PROJECT="$project" -e FP_TEST_PROVIDER="$provider" "$python" python -B /tests/mail.py "$@"
}
compose up -d --wait postgres
fixture prepare
compose exec -T postgres sh -ec 'export PGUSER=postgres PGPASSWORD="$(cat /run/fp/admin-password)"
    sh /etc/fp/provision-db.sh authorization /fixture/first-migration /fixture/first-runtime >/dev/null
    sh /etc/fp/provision-db.sh mail /fixture/second-migration /fixture/second-runtime application >/dev/null'
run_authority() {
    docker run --rm --network "$network" --user 999:999 -v "$root/client:/fixture:ro" \
        -e FP_DATABASE_URL_FILE=/fixture/authorization-migration "$authorization" "$@"
}
run_authority migrate
run_authority workload-key admit mail-test fixture-issuer /fixture/issuer.pub
# The Mail workload signs its recipient-directory proofs with its readiness key.
run_authority workload-key admit mail-test "fp.workload.$(printf "%064d" 0)" /fixture/readiness.pub
for org in org-first org-second; do run_authority install-policy mail-test "$org" 0 "/fixture/policy-$org"; done
# TEST FIXTURE ONLY: Identity's private sharing-names projection for Authorization's recipient broker.
docker run -d --name "$project-identity" --network "$network" --network-alias identity --user 999:999 --read-only \
    -v "$root/mailserver/identity.crt:/tls/tls.crt:ro" -v "$root/mailserver/identity.key:/tls/tls.key:ro" \
    -v "$root/client/identity-names.json:/names.json:ro" -v "$tests/identity_stub.py:/identity_stub.py:ro" \
    "$python" python -B /identity_stub.py /names.json >/dev/null
docker run -d --name "$project-authorization" --network "$network" --network-alias fp-client \
    --user 999:999 -v "$root/client:/run/fp:ro" -v "$root/client:/fixture:ro" -e FP_DATABASE_URL_FILE=/run/fp/authorization-runtime \
    -e FP_WORKLOAD_TRUST_FILE=/run/fp/trust -e FP_INSTALLATION_CEILING_FILE=/run/fp/ceiling \
    -e FP_GROUP_CHECK_POLICY_FILE=/fixture/group-admission.json \
    -e FP_DELEGATION_ISSUER=fixture-issuer -e FP_SETTINGS_GATEWAY_ISSUER=fixture-admin-gateway -e FP_SETTINGS_ADMIN_ORGANIZATION=org-first \
    -e FP_SHARING_DIRECTORY_ADMISSION_FILE=/run/fp/sharing-admission.json -e FP_SHARING_IDENTITY_ORIGIN=https://identity:8443 \
    -e FP_SHARING_IDENTITY_CA_FILE=/run/fp/ca.crt -e FP_SHARING_IDENTITY_KEY_FILE=/run/fp/sharing-identity.key \
    -e FP_SHARING_CURSOR_KEY_FILE=/run/fp/sharing-cursor.key "$authorization" >/dev/null
# GreenMail also submits (SMTP) for the Dovecot accounts, whose users share the fixture password perf-secret.
dovecot_users=labels:perf-secret@example.test,nokeywords:perf-secret@example.test
for n in $(seq -w 0 19); do dovecot_users="$dovecot_users,load$n:perf-secret@example.test"; done
# The organizations' mailboxes of PRD 0099 (src/routing/tests.rs).
for n in 0 1 2 3 4 5; do dovecot_users="$dovecot_users,route$n:perf-secret@example.test"; done
start_server() {
    docker run -d --name "$project-server" --network "$network" --network-alias mail --network-alias imposter \
        --memory 768m --cpus 1 -v "$root/mailserver:/certs:ro" \
        -e JAVA_OPTS=-Xmx384m -e GREENMAIL_OPTS="-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users.login=email \
            -Dgreenmail.users=alice:alice-secret@example.test,bob:bob-secret@example.test,carol:carol-secret@example.test,dave:dave-secret@example.test,erin:erin-secret@example.test,grace:grace-secret@example.test,perf:perf-secret@example.test,$dovecot_users \
            -Dgreenmail.tls.keystore.file=/certs/mail.p12 -Dgreenmail.tls.keystore.password=fixture-keystore -Dgreenmail.api.hostname=0.0.0.0" \
        "$greenmail" >/dev/null
}
# Engine A instead: tests/engine-a/provider.py stands at the same name and ports, on this network and on the engine's,
# where it has the address the revision names for Mail's own client. Pausing it takes the provider away, as with GreenMail.
start_engine() {
    mkdir -p "$root/engine/state" "$root/engine/tls" "$root/engine/work"
    cp "$root/mailserver/engine.crt" "$root/engine/tls/cert.pem"
    cp "$root/mailserver/engine.key" "$root/engine/tls/key.pem"
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$tests/engine-a:/harness:ro" -v "$FP_TEST_RENDERER:/renderer:ro" -v "$root/engine:/engine" \
        "$python" python -I -B /harness/provider.py start /engine/settings.json /engine/rendered
    engine up
    # shellcheck disable=SC1091
    . "$root/engine/state/plan.env"
    docker create --name "$project-server" --network "$network" --network-alias mail --network-alias imposter --user "$(id -u):$(id -g)" \
        --read-only --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
        -v "$tests/engine-a:/harness:ro" -v "$FP_TEST_RENDERER:/renderer:ro" -v "$root/engine:/engine" -v "$root/engine/state/secrets:/keys:ro" -v "$root/mailserver:/certs:ro" \
        "$python" python -I -B /harness/provider.py serve /keys /engine/settings.json /engine/work "$PLAN_SMTP_PORT" "$PLAN_SUBMISSION_PORT" "$PLAN_IMAPS_PORT" >/dev/null
    docker network connect --ip 192.0.2.40 "mail-engine-a-test-suite${project##*-}_engine" "$project-server"
    docker start "$project-server" >/dev/null
}
if [ "$provider" = engine-a ]; then start_engine; else start_server; fi
docker run -d --name "$project-relay" --network "$network" --network-alias relay --network-alias relay2 --network-alias relay3 --user 999:999 \
    -v "$root/mailserver:/certs:ro" -v "$tests:/tests:ro" "$python" python -B /tests/relay.py >/dev/null
docker run --rm --network "$network" -v "$root/client:/fixture:ro" -e FP_DATABASE_URL_FILE=/fixture/mail-migration "$mail" migrate
# start_mail [NAME [docker options]]: only the replica named mail serves requests.
start_mail() {
    local name=mail
    if [ $# -gt 0 ]; then name=$1; shift; fi
    if [ "$name" = mail ]; then set -- "$@" --network-alias client; fi
    docker run -d --name "$project-$name" --network "$network" "$@" \
        --read-only --cap-drop ALL --security-opt no-new-privileges --memory 256m --cpus 1 \
        -v "$root/client:/run/fp/workload:ro" \
        -v "$root/client/mail-credential.key:/run/fp/application/secrets/mail-credential-key:ro" \
        -v "$root/client/mail-destinations.json:/run/fp/application/egress/mail-destinations.json:ro" "$mail" >/dev/null
}
start_mail
# PRD 0093 E-1: no engine is selected here, as in every deployment so far. The stack then holds no engine workload and
# Mail opens no mail listener.
bash tests/engine-none.sh check "$project" "$network" "$mail"
# What the worker, the database and the relay were doing. Synthetic data only.
state_on_failure() {
    as_owner <<'SQL' || true
SELECT 'account', email, username, status, status_code, revision, sync_requested, sync_claim, sync_lease_until - clock_timestamp(), next_sync_at - clock_timestamp(),
    clock_timestamp() - last_sync_at FROM account ORDER BY email;
SELECT 'submission', subject, status, phase, attempts, error_code, sent_copy, lease_until - clock_timestamp(), reconcile_next - clock_timestamp()
    FROM submission ORDER BY updated_at DESC LIMIT 12;
SELECT 'session', pid, state, wait_event_type, wait_event, pg_blocking_pids(pid), clock_timestamp() - query_start, left(regexp_replace(query, '\s+', ' ', 'g'), 160)
    FROM pg_stat_activity WHERE usename=current_user OR usename LIKE 'fp_mail%';
SQL
    docker logs --tail 5 "$project-relay" 2>&1 || true
    fixture relay_state || true
}
on_failure() { state_on_failure; docker logs --tail 80 "$project-mail" 2>&1 || true; docker logs "$project-server" 2>&1 | grep -v "^\s*at \|^Caused\|^Exception\|\.\.\. [0-9]* more" | tail -15 || true
    [ "$provider" != engine-a ] || engine logs 200 || true; }
run_phase() { fixture "$@" || { on_failure; exit 1; }; }
expect() { [ "$2" = "$3" ] || { echo "FAIL $1: expected '$3', found '$2'"; on_failure; exit 1; }; }

# Browser runs: a fixture host mounts the built module under the Shell CSP and Chromium drives it.
start_host() {
    docker run -d --name "$project-host" --network "$network" --user 999:999 -v "$root/client:/fixture" -v "$tests:/tests:ro" \
        -v "$root/mailserver:/mailserver:ro" -v "${FP_TEST_DIST:?Set FP_TEST_DIST to the built module}:/dist:ro" \
        -v "$platform/components/design-system/src:/design-system/src:ro" "$python" python -B /tests/ui/host.py >/dev/null
}
evidence=${FP_MAIL_SCREENSHOTS:-$root/evidence}
browse() {
    mkdir -p "$evidence"
    docker run --rm --network "container:$project-host" --shm-size 512m --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$tests/ui/$1:/fixture-test/mail.mjs:ro" \
        -v "$evidence:/evidence" --entrypoint node "${FP_TEST_BROWSER_IMAGE:?Set FP_TEST_BROWSER_IMAGE}" mail.mjs \
        || { docker logs --tail 40 "$project-host"; on_failure; docker rm -f "$project-host" >/dev/null; exit 1; }
    docker rm -f "$project-host" >/dev/null
}
# Runs a phase while sampling the Mail container's CPU and memory every 5 s.
measured() {
    ( while docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$project-mail" 2>/dev/null; do sleep 5; done ) > "$root/stats" &
    sampler=$!
    run_phase "$1"
    kill "$sampler" 2>/dev/null || true
    awk -v phase="$1" '{gsub("%","",$1); cpu+=$1; if ($1>max) max=$1; split($2,m,"MiB"); if (m[1]+0>mem) mem=m[1]+0; n++} END {printf "MEASURE {\"phase\": \"%s\", \"mail_cpu_avg_percent\": %.1f, \"mail_cpu_peak_percent\": %.1f, \"mail_memory_peak_mib\": %.1f, \"samples\": %d}\n", phase, cpu/n, max, mem, n}' "$root/stats"
}

if [ "${FP_TEST_SUITE:-api}" = performance ]; then
    # org-second gains 20 synthetic members, each connecting its own Dovecot account in accounts_load.
    run_authority install-policy mail-test org-second 1 /fixture/policy-org-second-load
    docker run -d --name "$project-dovecot" --network "$network" --network-alias dovecot --memory 512m --cpus 1 \
        -e USER_PASSWORD=perf-secret -v "$root/mailserver/dovecot.crt:/etc/dovecot/ssl/tls.crt:ro" \
        -v "$root/mailserver/dovecot.key:/etc/dovecot/ssl/tls.key:ro" -v "$tests/dovecot-special-use.conf:/etc/dovecot/conf.d/zz-special-use.conf:ro" \
        -v "$tests/dovecot-no-keywords.conf:/etc/dovecot/conf.d/zz-no-keywords.conf:ro" "$dovecot" >/dev/null
    measured performance
    # PRD 0065 R-7: Mail is restarted between preparing the messages and sending them, so that its peak is the deliveries'.
    run_phase largest
    docker restart "$project-mail" >/dev/null
    measured largest_due
    [ "$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}} {{.State.Running}}' "$project-mail")" = 'false 0 true' ] || { echo 'FAIL Mail ran out of memory'; exit 1; }
    run_phase labels
    measured accounts_load
    run_phase sync_followup
    # B-13 needs all three levels: Alice gets the settings permissions for the server (in org-first) and for org-second.
    run_authority install-policy mail-test org-first 1 /fixture/policy-org-first-settings
    run_authority install-policy mail-test org-second 2 /fixture/policy-org-second-load-settings
    run_phase blocking_load
    start_host
    browse scroll.mjs
    run_phase labels_verify
    echo 'PASS Mail performance verification'
    exit 0
fi
# routing-ui: only the administrator's page of PRD 0099.
if [ "${FP_TEST_SUITE:-api}" = ui ] || [ "${FP_TEST_SUITE:-api}" = routing-ui ]; then
    run_phase ui_seed
    # PRD 0067 B-8: the fixture host sets the server's and the organization's blocked senders as Alice, who administers both.
    run_authority install-policy mail-test org-first 1 /fixture/policy-org-first-browsing
    start_host
    browse routing.mjs
    [ "$FP_TEST_SUITE" = ui ] || exit 0
    start_host
    mkdir -p "$evidence"
    rm -f "$evidence/withdraw-requested" "$evidence/withdrawn"
    docker run --rm --name "$project-browser" --network "container:$project-host" --shm-size 512m --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -v "$tests/ui/browser.mjs:/fixture-test/mail.mjs:ro" -v "$evidence:/evidence" \
        --entrypoint node "${FP_TEST_BROWSER_IMAGE:?Set FP_TEST_BROWSER_IMAGE}" mail.mjs &
    browser=$!
    # The notification check asks for Alice's Mail permission to be withdrawn with a real Authorization policy.
    while kill -0 "$browser" 2>/dev/null && [ ! -e "$evidence/withdraw-requested" ]; do sleep 1; done
    if [ -e "$evidence/withdraw-requested" ]; then
        run_authority install-policy mail-test org-first 2 /fixture/policy-org-first-revoked
        touch "$evidence/withdrawn"
    fi
    wait "$browser" || { docker logs --tail 40 "$project-host"; on_failure; docker rm -f "$project-host" >/dev/null; exit 1; }
    docker rm -f "$project-host" >/dev/null
    run_phase ui_verify
    echo 'PASS Mail browser verification'
    exit 0
fi
if [ "${FP_TEST_SUITE:-api}" = limits ]; then
    run_phase setup
    . "$tests/limits.sh"
    exit 0
fi
if [ "${FP_TEST_SUITE:-api}" = first ]; then
    run_phase setup
    . "$tests/first-sync.sh"
    exit 0
fi
if [ "${FP_TEST_SUITE:-api}" = access ]; then
    run_phase setup
    base_policy=policy-org-first
    . "$tests/background-access.sh"
    exit 0
fi
if [ "${FP_TEST_SUITE:-api}" = received ]; then
    run_phase setup
    . "$tests/received-bounds.sh"
    exit 0
fi
# PRD 0093: Mail's own hosting state, in this PostgreSQL as Mail reaches it (the runtime role, over TLS), with the test
# double as the engine; and migrations 0016 to 0024 over the schema before them, as the migration role in a schema of its own.
# The image is the Dockerfile's test target, which holds the compiled tests.
hosting_tests() {
    docker run --rm --network "$network" -v "$root/client:/fixture:ro" -v "$root/dovecot-exchange:/exchange" -e FP_MAIL_TEST_BUNDLE=/fixture \
        -e FP_MAIL_TEST_MIGRATION_URL_FILE=/fixture/mail-migration -e FP_MAIL_TEST_DOVECOT_EXCHANGE=/exchange \
        "${FP_TEST_MAIL_UNIT_IMAGE:?Set FP_TEST_MAIL_UNIT_IMAGE, or run bash tests/compat.sh}" \
        sh -ec 'CC=musl-gcc cargo test --target "$(uname -m)-unknown-linux-musl" --locked --offline --release "$@"' sh "$@" 2>&1
}
# hosting_ran COUNT TEST-ARGUMENTS: the tests pass, and as many as expected ran.
hosting_ran() {
    local expected=$1 output
    shift
    output=$(hosting_tests "$@") || { echo "$output" | tail -60; echo 'FAIL the hosting state tests (PRD 0093)'; exit 1; }
    grep -q "^test result: ok. $expected passed; 0 failed; 0 ignored" <<<"$output" || { echo "$output" | tail -20; echo "FAIL the hosting state tests did not all run: $*"; exit 1; }
}
mkdir "$root/dovecot-exchange"
chmod 0777 "$root/dovecot-exchange"
# PRD 0099: routes of an organization's mailbox, with the platform's grants and the receiver given by the tests.
routing_tests() {
    docker stop "$project-mail" >/dev/null
    hosting_ran 14 routing::tests -- --ignored --test-threads=1
    docker start "$project-mail" >/dev/null
    echo 'PASS PRD 0099 without a call by the platform (PRD 0100): new mail of an organization'"'"'s mailbox taken once with its delivery, old and blocked mail never, a copy and a renumbered mailbox held, limits that lose nothing, nothing without authority and an end within 5 seconds of a withdrawal, claims and outcomes, pause, change, reassignment, removal and retention; one effect at a given receiver after lost answers, every answer of it, its reading back of parts and nobody else; an application sends only from an opened address with its own grant, once for an operation ID, waits without the grant and fails after a day, and cannot use up the space of others; a pass that began before a change gives the new destination nothing that waited; the backlog of applications leaves room for members; no member has the mailbox. No application was called'
}
# The same at the running service: a receiver reads the parts of a delivery (tests/routing_parts.py, which also stands in for
# the platform's calls between applications; the real Authorization decides about the administrator). An organization of its own.
reading_parts() {
    mkdir "$root/packages"
    docker run --rm --network bridge -v "$root/packages:/packages" -v "$tests:/tests:ro" "$python" pip install -q --disable-pip-version-check \
        --root-user-action=ignore --no-cache-dir --require-hashes --target /packages -r /tests/manifest-requirements.lock
    run_authority install-policy mail-test org-routing 0 /fixture/policy-org-routing
    docker stop "$project-mail" >/dev/null
    # The routes that src/routing/tests.rs left have grants like "grant-1". The platform's SDK does not ask about these, nor
    # about the grants asked about with them. Mail itself takes only UUIDs.
    as_owner >/dev/null <<'SQL'
UPDATE mail_route SET state='paused' WHERE state='active';
SQL
    start_mail parts --network-alias client -v "$root/client/application-services.json:/run/fp/workload/application.json:ro"
    docker run --rm --network "$network" --network-alias services --user 999:999 -v "$root/client:/fixture" -v "$root/mailserver:/mailserver:ro" \
        -v "$tests:/tests:ro" -v "$platform/contracts/services:/services:ro" -v "$root/packages:/packages:ro" \
        -e PYTHONPATH=/packages:/services/conformance "$python" python -B /tests/routing_parts.py \
        || { on_failure; docker logs --tail 40 "$project-parts" 2>&1; exit 1; }
    docker rm -f "$project-parts" >/dev/null
    docker start "$project-mail" >/dev/null
}
if [ "${FP_TEST_SUITE:-api}" = routing ]; then
    routing_tests
    reading_parts
    run_authority install-policy mail-test org-first 1 /fixture/policy-org-first-routing
    run_authority install-policy mail-test org-second 1 /fixture/policy-org-second-routing
    run_phase answering
    run_phase routing_http
    bash "$tests/openapi.sh" "$root/client/openapi-routing.json" openapi_answers.py || { on_failure; exit 1; }
    exit 0
fi
# The mailboxes of these tests exist only in GreenMail.
if [ "$provider" = greenmail ]; then
    routing_tests
    reading_parts
else
    echo "NOT RUN with $provider: the tests of PRD 0099 (the suite with GreenMail runs them)"
fi
# The service is stopped meanwhile: its workers take work from the same tables, and would synchronize, and change, the
# accounts and submissions these tests write. Until 2026-12-27 it ran beside them, and a test could fail for it.
docker stop "$project-mail" >/dev/null
hosting_ran 52 hosting -- --ignored --skip pinned_dovecot --skip over_http
# The hash Mail keeps of a credential is one the pinned Dovecot of Engine A checks: Dovecot verifies a hash the layer
# made, and the layer verifies one Dovecot made. Dovecot runs with no network. Synthetic secrets only.
engine_dovecot=dovecot/dovecot:2.4.5@sha256:9d18926dae1304cc7daff288c62bb85dbb438375bfa52ee025c47d6eed1863bd
grep -qF "\"image\": \"$engine_dovecot\"" parity/baseline.json || { echo 'FAIL the Dovecot image here is not the one pinned in parity/baseline.json'; exit 1; }
hosting_ran 1 hosting::tests::pinned_dovecot_is_given_a_hash_of_this_layer -- --ignored --exact
docker run --rm --network none --entrypoint /bin/sh -v "$root/dovecot-exchange:/exchange" -v "$tests/hosting-dovecot.sh:/hosting-dovecot.sh:ro" \
    "$engine_dovecot" /hosting-dovecot.sh
hosting_ran 1 hosting::tests::pinned_dovecot_wrote_a_hash_that_this_layer_accepts -- --ignored --exact
docker start "$project-mail" >/dev/null
run_phase answering
# PRD 0098: only the test build has the answer that everyone may use Mail (src/background.rs). The tests hold its mark, which
# shows that the search finds it; the program of the image does not.
everyone='TEST BUILD ONLY: everyone may use Mail'
docker run --rm --network none "$FP_TEST_MAIL_UNIT_IMAGE" sh -ec 'find target -type f -executable -name "fp_mail-*" -exec grep -qaF "$1" {} \; -print | grep -q .' sh "$everyone" \
    || { echo 'FAIL the test build does not hold the mark of the answer that everyone may use Mail'; exit 1; }
docker cp -q "$project-mail:/usr/local/bin/fp-mail" "$root/fp-mail"
grep -qaF 'mail background access' "$root/fp-mail" || { echo 'FAIL the program of the image could not be read'; exit 1; }
! grep -qaF "$everyone" "$root/fp-mail" || { echo 'FAIL the program of the image can let everyone use Mail without asking the platform'; exit 1; }
rm -f "$root/fp-mail"
echo 'PASS PRD 0098: the program of the image does not contain the test answer that everyone may use Mail'
echo "PASS PRD 0093: the pinned Dovecot ($engine_dovecot) verifies an Argon2id hash of the hosting layer for its secret and for no other, and the layer verifies a hash that Dovecot made"
for statement in 'ALTER TABLE hosted_mailbox DROP CONSTRAINT hosted_mailbox_organization_domain_id_fkey' 'ALTER TABLE hosted_domain DROP CONSTRAINT hosted_domain_pkey' \
    'DROP TABLE hosted_delivery' 'DROP TABLE hosting_intent' 'DROP TABLE hosting_server_intent' 'DROP TABLE hosting_server_intent_before' 'DROP INDEX hosting_place_writer' 'DROP TABLE hosting_move' 'ALTER TABLE hosting_server_revision DROP COLUMN engine_hash' 'ALTER TABLE hosting_revision ADD COLUMN extra integer' 'ALTER TABLE mail_audit DROP COLUMN revision'; do
    if echo "$statement;" | as_runtime >/dev/null 2>&1; then echo "FAIL the runtime role changed the hosting schema: $statement"; exit 1; fi
done
[ "$(echo "SELECT count(*) FROM hosted_domain WHERE organization LIKE 'org-hosting-%';" | as_runtime)" -ge 1 ] || { echo 'FAIL the hosting tests left no row where Mail keeps hosting state'; exit 1; }
echo 'PASS PRD 0093 hosting state against PostgreSQL and the test double: organizations kept apart (E-15), what Mail refuses writes nothing and what the engine refuses is taken back, audit records without content for each operation and no secret or name in an intent (E-17), revocation through the engine, failing closed at every step (E-16), pending never active, a change in force only by the generation acknowledged for it, the engine asked only after the intent is committed, crashes and failed commits replayed by the reconciler, for the changes of an organization and for the values of the server itself (which a refusal of the engine takes back too), a conflict from the engine always a refusal and a repetition answered by the engine that applied the operation, access taken away in force only when the engine says that sessions ended, nothing without an engine (E-1), one writer for a domain that moves, whatever step the process dies at (E-25, E-32: the state machine, with two installations in memory), and migrations 0016 to 0024 over the earlier schema; the runtime role can not change the hosting schema'
run_phase harness
run_phase setup
run_phase increment1
# Restart recovery: the service resumes from persisted state without duplicates.
docker restart "$project-mail" >/dev/null
run_phase persisted
# Outage: cached mail stays readable while the server is unreachable.
docker pause "$project-server" >/dev/null
run_phase outage
docker unpause "$project-server" >/dev/null
run_phase recovered
run_phase productivity
run_phase automation
run_phase sharing
revision=1
if [ "${FP_TEST_GROUPS:-0}" = 1 ]; then
    # Requires an Authorization build with the scoped group-membership contract (FP_TEST_AUTHORIZATION_IMAGE).
    run_authority install-policy mail-test org-first 1 /fixture/policy-org-first-groups
    run_phase groups
    run_authority install-policy mail-test org-first 2 /fixture/policy-org-first-groups-withdrawn
    run_phase groups_withdrawn
    revision=3
else
    run_phase groups_unavailable
fi
run_phase ambiguous
# Scheduling capability: a fresh relay cuts its next submission after DATA again.
docker restart "$project-relay" >/dev/null
run_phase scheduling_ambiguous
run_phase scheduling
run_phase scheduling_failed
docker pause "$project-server" >/dev/null
run_phase scheduling_cancel
docker unpause "$project-server" >/dev/null
docker restart "$project-mail" >/dev/null
run_phase scheduling_persisted
run_phase credentials
# PRD 0067: personal blocked senders. The relay refuses Junk for one mailbox, then cuts a connection after a COPY.
# junk_inbox COLUMNS CONDITION: Inbox messages of the mailbox whose Junk the relay controls.
junk_inbox() { as_owner <<SQL
SELECT $1 FROM message m JOIN folder f ON f.id=m.folder_id JOIN account a ON a.id=m.account_id
    WHERE a.email='junk@example.test' AND f.role='inbox' AND $2;
SQL
}
run_phase blocking
run_phase blocking_refused
run_phase blocking_cut
# A cut COPY whose copy can't be read completely afterwards: the move stays pending, with its target, until it can.
run_phase blocking_incomplete
expect 'a blocked message whose earlier copy could not be confirmed' "$(junk_inbox 'm.blocked, m.rules_applied, m.move_target IS NOT NULL' "m.subject='URGENT short read'")" 't|f|t'
# The server offers MOVE again meanwhile: still one copy in Junk, and the message still pending.
run_phase blocking_regained
expect 'an unconfirmed copy on a server that offers MOVE again' "$(junk_inbox 'm.blocked, m.rules_applied, m.move_target IS NOT NULL' "m.subject='URGENT short read'")" 't|f|t'
run_phase blocking_completed
# Neither MOVE nor UIDPLUS: Mail never sends EXPUNGE on its own. Blocked mail waits; a rule's move is left out.
run_phase blocking_untargeted
expect 'a blocked message that can not be removed exactly' "$(junk_inbox 'm.blocked, m.rules_applied, m.move_target IS NOT NULL' "m.subject='No exact removal'")" 't|f|f'
expect 'a message whose rule could not move it' "$(junk_inbox 'm.blocked, m.rules_applied, m.move_target IS NOT NULL' "m.subject='Filed without removal'")" 'f|t|f'
run_phase blocking_targeted
# 500 blocked messages that can't move hold up neither the rules nor later blocked mail.
run_phase blocking_backlog
expect 'pending blocked messages' "$(junk_inbox 'count(*)' "m.blocked AND NOT m.rules_applied AND m.subject LIKE 'Backlog %'")" 500
# Each of the 500 becomes a move that may have been copied and can't be looked for: its Message-ID can't be searched.
as_owner >/dev/null <<'SQL'
UPDATE message m SET message_id='"' || m.message_id, move_target=(SELECT id FROM folder f WHERE f.account_id=m.account_id AND f.role='junk')
    WHERE m.subject LIKE 'Backlog %' AND m.blocked AND NOT m.rules_applied;
SQL
run_phase blocking_behind
expect 'blocked messages whose move is unresolved' "$(junk_inbox 'count(*)' "m.blocked AND NOT m.rules_applied AND m.move_target IS NOT NULL AND m.subject LIKE 'Backlog %'")" 500
as_owner >/dev/null <<'SQL'
UPDATE message SET message_id=substr(message_id, 2) WHERE subject LIKE 'Backlog %' AND message_id LIKE '"%';
SQL
run_phase blocking_drained
# A folder whose bodies the provider refuses for good must not make Mail synchronize its account without end.
run_phase sync_stuck
# PRD 0067: the server and organization levels and diagnosis need the platform's settings permissions, which Authorization
# checks for Mail on every request. First nobody has one.
run_phase levels_refused
base_policy=policy-org-first
if [ "${FP_TEST_GROUPS:-0}" = 1 ]; then base_policy=policy-org-first-groups-withdrawn; fi
# One permission alone for each of two members (platform PRD 0066 S-5).
run_authority install-policy mail-test org-first "$revision" /fixture/policy-org-first-settings-single
run_phase levels_single
revision=$((revision + 1))
run_authority install-policy mail-test org-first "$revision" /fixture/policy-org-first-settings
run_authority install-policy mail-test org-second 1 /fixture/policy-org-second-settings
run_phase levels
# PRD 0093 E-11: the hosting routes over HTTP with an engine selected. Mail's router on a loopback listener of the test,
# the test double as its engine, this PostgreSQL and this Authorization, which now knows who administers an organization.
# The service is stopped meanwhile, as above.
docker stop "$project-mail" >/dev/null
hosting_ran 1 hosting::tests::the_hosting_routes_answer_over_http_with_an_engine_selected -- --ignored --exact
docker start "$project-mail" >/dev/null
run_phase answering
echo 'PASS PRD 0093 E-11: over HTTP with an engine selected, an administrator connected, disabled, restored and revoked a hosted mailbox, each request decided by Authorization; another organization and a request without a delegation got nothing; the member could not change the connection of the hosted account'
run_phase levels_blocking
run_phase levels_shown
run_phase levels_lookup
# Settings v1: a refused test is not recorded in the platform's Audit, so no refusal may depend on what is stored about the
# member. Rules are read only for a sender that is not blocked: with rules that Mail can't read, both senders get an answer.
as_owner <<'SQL'
INSERT INTO rule_set (account_id,rules) SELECT id, '[{"later":true}]' FROM account WHERE organization='org-first' AND email='alice@example.test'
    ON CONFLICT (account_id) DO UPDATE SET rules=rule_set.rules || '[{"later":true}]';
SQL
run_phase levels_lookup_unreadable
as_owner <<'SQL'
UPDATE rule_set SET rules=rules - (-1) WHERE account_id=(SELECT id FROM account WHERE organization='org-first' AND email='alice@example.test');
SQL
run_phase levels_limit
run_phase levels_inherited
run_phase levels_personal
run_phase levels_lock
run_phase levels_diagnosis
# Authorization can't read its policy and answers 503 until the session that holds the table is ended.
as_authority >/dev/null 2>&1 <<'SQL' &
BEGIN;
LOCK TABLE organization_policy IN ACCESS EXCLUSIVE MODE;
SELECT pg_sleep(300);
SQL
holder=$!
for _ in $(seq 1 30); do
    held=$(as_authority <<'SQL'
SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE c.relname='organization_policy' AND l.mode='AccessExclusiveLock' AND l.granted;
SQL
    )
    [ "$held" = 0 ] || break
    sleep 1
done
expect 'the lock on the Authorization policy' "$held" 1
run_phase levels_unavailable
as_authority >/dev/null <<'SQL'
SELECT pg_terminate_backend(l.pid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation
    WHERE c.relname='organization_policy' AND l.mode='AccessExclusiveLock' AND l.pid <> pg_backend_pid();
SQL
wait "$holder" || true
run_phase levels_available
# The permissions are withdrawn while Alice and Olivia stay members of Mail: a retry is checked like any other request.
run_authority install-policy mail-test org-first "$((revision + 1))" /fixture/policy-org-first-settings-withdrawn
run_phase levels_withdrawn
run_authority install-policy mail-test org-first "$((revision + 2))" /fixture/policy-org-first-settings
run_phase levels_cleared
run_phase levels_applied
# A synchronization decides about new mail on one consistent view of the levels. It is held between its reads while a
# sender is unblocked at the server and then, in a second transaction, the mailbox's domain is added by the organization.
# Nothing here depends on timing: each step waits for the lock state that the step before it produces.
# level_locks TABLE CONDITION: lock requests on a table of Mail's database.
level_locks() { as_owner <<SQL
SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE c.relname='$1' AND $2;
SQL
}
# await_state WHAT COMMAND...: wait until the command succeeds.
await_state() {
    local what=$1
    shift
    for _ in $(seq 1 120); do
        if "$@"; then return 0; fi
        sleep 1
    done
    echo "FAIL timed out waiting for $what"; exit 1
}
entries_locked() { [ "$(level_locks level_entry "l.mode='AccessExclusiveLock' AND l.granted")" = 1 ]; }
reader_waits() { [ "$(level_locks level_entry "l.mode='AccessShareLock' AND NOT l.granted")" = 1 ]; }
# A writer is done, or waits for the rows that a reader still holds.
first_settled() { ! kill -0 "$first" 2>/dev/null || [ "$(level_locks level_setting "l.mode='AccessExclusiveLock' AND NOT l.granted")" = 1 ]; }
# The second writer waits: for the entries, behind the reader, or for the rows, behind the first writer.
second_settled() {
    [ "$(level_locks level_entry "l.mode='RowExclusiveLock' AND NOT l.granted")" = 1 ] \
        || [ "$(level_locks level_setting "l.mode='AccessExclusiveLock' AND NOT l.granted")" = 2 ]
}
run_phase levels_race_setup
# 1. The reader can read the rows of the levels and then has to wait for the server's entries.
as_owner >/dev/null 2>&1 <<'SQL' &
BEGIN;
LOCK TABLE level_entry IN ACCESS EXCLUSIVE MODE;
SELECT pg_sleep(600);
SQL
gate=$!
await_state 'the lock on the entries' entries_locked
run_phase levels_race_send
await_state 'the synchronization to wait for the entries' reader_waits
# 2. The server no longer blocks the sender. This writer changes only the server's row, which a reader that reads level by
#    level has read and released: it commits at once. A reader with one view of the levels still holds the rows, and the
#    writer waits for it. (The entry itself stays behind an unset list until the phase clears it, so that this step needs
#    nothing that the held reader is waiting for.)
as_owner >/dev/null 2>&1 <<'SQL' &
BEGIN;
LOCK TABLE level_setting IN ACCESS EXCLUSIVE MODE;
UPDATE level_setting SET blocked_senders_set=false, revision=revision+1 WHERE level='server';
COMMIT;
SQL
first=$!
await_state 'the first writer' first_settled
# 3. Then the organization names the mailbox's domain. This writer keeps the rows locked until it commits, so the reader
#    can't read the organization's level before this change is complete.
as_owner >/dev/null 2>&1 <<'SQL' &
BEGIN;
LOCK TABLE level_setting IN ACCESS EXCLUSIVE MODE;
INSERT INTO level_setting (level,organization,revision,domains_set) VALUES ('organization','org-first',1,true)
    ON CONFLICT (level,organization) DO UPDATE SET domains_set=true, revision=level_setting.revision+1;
INSERT INTO level_entry (level,organization,list,position,entry) VALUES ('organization','org-first','domain',1,'example.test');
COMMIT;
SQL
second=$!
await_state 'the second writer' second_settled
# 4. The reader goes on.
as_owner >/dev/null <<'SQL'
SELECT pg_terminate_backend(l.pid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation
    WHERE c.relname='level_entry' AND l.mode='AccessExclusiveLock' AND l.granted AND l.pid <> pg_backend_pid();
SQL
wait "$gate" || true
wait "$first" || { echo 'FAIL the first writer'; exit 1; }
wait "$second" || { echo 'FAIL the second writer'; exit 1; }
expect 'the levels after both writers' "$(as_owner <<'SQL'
SELECT (SELECT blocked_senders_set FROM level_setting WHERE level='server'),
    (SELECT count(*) FROM level_entry WHERE level='organization' AND organization='org-first' AND list='domain' AND entry='example.test');
SQL
)" 'f|1'
run_phase levels_race
# A server limit below organizations' stored limits needs a confirmation that fits one administrator's one change. Olivia is
# a second server administrator for this.
run_authority install-policy mail-test org-first "$((revision + 3))" /fixture/policy-org-first-settings-two
run_phase levels_confirm
run_phase levels_conformance
expect 'the confirmation of a server limit in the audit and the replay records' "$(as_owner <<'SQL'
SELECT (SELECT count(*) FROM mail_audit WHERE action LIKE 'settings.%' AND (target IS NOT NULL AND action NOT IN ('settings.diagnosis.read','settings.lookup.read') OR outcome <> 'success' AND NOT (action='settings.lookup.read' AND outcome='no-mailbox'))),
    (SELECT count(*) FROM setting_request WHERE response::text ~ 'LIMIT_CONFIRMATION_REQUIRED|organizations'),
    (SELECT count(DISTINCT challenge) = count(*) FROM level_setting);
SQL
)" '0|0|t'
# A member's choice of days to keep content, against a limit that an administrator lowers at the same moment. Mail checks
# the limits and stores the choice in one transaction that holds both levels, so one of the two is first. Nothing here
# depends on timing: each step waits for the lock state that the step before it produces.
# retention_race KIND LEVEL GATE: the member creates or updates an account (KIND) with 45 days, an administrator sets a
# LEVEL limit of 20 days, and meanwhile this script holds GATE:
#   account  the account table, against writes. The member's write has checked the limits and waits to store its choice;
#            then the limit is lowered through the API. That write has to wait for the member's, or the member's has to fail.
#   server   the server's row. The limit write waits for it first and the member's write behind it: the limit wins.
# With LEVEL organization the organization has no row yet, so the limit write is also the one that creates it.
# Statements of Mail's runtime role that wait for a lock (a role sees the statements of its own sessions).
race_waiting() { as_runtime <<SQL
SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '$1' AND pid <> pg_backend_pid();
SQL
}
race_gate() { as_owner <<'SQL'
SELECT count(*) FROM pg_stat_activity WHERE application_name='retention-race-gate' AND query LIKE 'SELECT pg_sleep%';
SQL
}
race_gate_held() { [ "$(race_gate)" = 1 ]; }
# race_settled PID PATTERN COUNT: the request has been answered, or that many statements like PATTERN wait for a lock.
race_settled() { ! kill -0 "$1" 2>/dev/null || [ "$(race_waiting "$2")" -ge "$3" ]; }
retention_race() {
    local kind=$1 level=$2 gate=$3 hold member limit order holder
    fixture retention_race_setup "$kind" "$level" "$gate" || { on_failure; exit 1; }
    if [ "$level" = organization ]; then
        echo "DELETE FROM level_setting WHERE level='organization' AND organization='org-first';" | as_owner >/dev/null
    fi
    if [ "$gate" = account ]; then hold='LOCK TABLE account IN SHARE MODE'; else hold="SELECT 1 FROM level_setting WHERE level='server' FOR UPDATE"; fi
    as_owner >/dev/null 2>&1 <<SQL &
SET application_name='retention-race-gate';
BEGIN;
$hold;
SELECT pg_sleep(600);
SQL
    holder=$!
    await_state 'the lock that holds the race' race_gate_held
    if [ "$gate" = account ]; then
        fixture retention_race_member "$kind" "$level" "$gate" &
        member=$!
        if [ "$kind" = update ]; then
            await_state "the member's write to wait for the account table" race_settled "$member" 'UPDATE account SET display_name%' 1
        else
            await_state "the member's write to wait for the account table" race_settled "$member" 'INSERT INTO account (organization,actor,id,%' 1
        fi
        kill -0 "$member" 2>/dev/null || { echo "FAIL the member's write did not wait for the account table"; exit 1; }
        fixture retention_race_limit "$kind" "$level" "$gate" &
        limit=$!
        await_state 'the limit write to finish or to wait' race_settled "$limit" '%level_setting%' 1
        if kill -0 "$limit" 2>/dev/null; then order=member-first; else order=limit-first; fi
    else
        fixture retention_race_limit "$kind" "$level" "$gate" &
        limit=$!
        await_state 'the limit write to wait for the server row' race_settled "$limit" '%level_setting%' 1
        kill -0 "$limit" 2>/dev/null || { echo 'FAIL the limit write did not wait for the server row'; exit 1; }
        fixture retention_race_member "$kind" "$level" "$gate" &
        member=$!
        await_state "the member's write to finish or to wait behind the limit write" race_settled "$member" '%level_setting%' 2
        if kill -0 "$member" 2>/dev/null; then order=limit-first; else order=member-first; fi
    fi
    echo "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='retention-race-gate' AND pid <> pg_backend_pid();" | as_owner >/dev/null
    wait "$holder" || true
    wait "$member" || { echo "FAIL the member's write"; on_failure; exit 1; }
    wait "$limit" || { echo 'FAIL the limit write'; on_failure; exit 1; }
    fixture retention_race_check "$kind" "$level" "$gate" "$order" || { on_failure; exit 1; }
}
for kind in update create; do
    retention_race "$kind" server account
    retention_race "$kind" server server
    retention_race "$kind" organization account
done
# References in the settings: the default account, and the accounts that rules and days are listed for.
run_phase levels_references
# The 409 answers of the account and settings writes, as the service sent them, against mail.openapi.json.
run_phase openapi_conflicts
bash "$tests/openapi.sh" "$root/client/openapi-conflicts.json" || { on_failure; exit 1; }
next=$((revision + 4))
if [ "${FP_TEST_GROUPS:-0}" = 1 ]; then
    # A default account reached only through a group: Olivia is in mail-team, and a third member is in no group.
    run_authority install-policy mail-test org-first "$next" /fixture/policy-org-first-settings-groups
    run_phase levels_references_groups
    next=$((next + 1))
fi
run_authority install-policy mail-test org-first "$next" "/fixture/$base_policy"
run_authority install-policy mail-test org-second 2 /fixture/policy-org-second
revision=$((next + 1))
# Diagnosed members: Alice and Olivia, and with the group phase the third member.
diagnosed=2
if [ "${FP_TEST_GROUPS:-0}" = 1 ]; then diagnosed=3; fi
expect 'audited server, organization and diagnosis requests without a value' "$(as_owner <<'SQL'
SELECT (SELECT count(*) FROM mail_audit WHERE action IN ('settings.server.update','settings.organization.update') AND target IS NOT NULL),
    (SELECT count(*) > 0 FROM mail_audit WHERE action='settings.server.update' AND outcome='success'),
    (SELECT count(*) > 0 FROM mail_audit WHERE action='settings.organization.update' AND organization='org-second'),
    (SELECT count(*) FROM mail_audit WHERE action='settings.diagnosis.read' AND target IS NULL),
    (SELECT count(DISTINCT target) FROM mail_audit WHERE action='settings.diagnosis.read' AND organization='org-first'),
    (SELECT count(*) FROM mail_audit WHERE action LIKE 'settings.%' AND (action ~ 'test|SYNTHETIC' OR outcome <> 'success' AND NOT (action='settings.lookup.read' AND outcome='no-mailbox'))),
    (SELECT count(*) FROM mail_audit WHERE action='settings.lookup.read' AND (target IS NULL OR organization <> 'org-first' OR outcome NOT IN ('success','no-mailbox'))),
    (SELECT count(*) FILTER (WHERE outcome='success') > 0 AND count(*) FILTER (WHERE outcome='no-mailbox') = 2 FROM mail_audit WHERE action='settings.lookup.read');
SQL
)" "0|t|t|0|$diagnosed|0|0|t"
echo 'PASS each server and organization write, each diagnosis and each lookup of a sender was audited with its actor, a diagnosis and a lookup with the member it looked at, never a value, a mailbox or a sender'
# holds CONDITION: whether the database says so, for await_state.
holds() { [ "$(echo "SELECT ($1)::int;" | as_owner)" = 1 ]; }
# PRD 0062: a Sent-copy search has its own clock and always ends. The database shows what the API does not: the stored
# content and the search's schedule. close_window moves a submission's clock past the ten-minute window.
submission_row() { as_owner <<SQL
SELECT $2 FROM submission WHERE subject='$1';
SQL
}
close_window() { as_owner <<SQL
UPDATE submission SET reconcile_since=clock_timestamp() - interval '11 minutes', reconcile_next=clock_timestamp(),
    claim=NULL, lease_until=NULL WHERE subject='$1';
SQL
}
stored() { submission_row "$1" "(raw IS NOT NULL)::text || ' ' || (copy IS NOT NULL)::text"; }
docker restart "$project-relay" >/dev/null
run_phase reconcile_folderless
expect 'content of a delivered message with a confirmed copy' "$(stored Folderless)" 'false false'
docker restart "$project-relay" >/dev/null
run_phase reconcile_unknown
close_window 'Unknown copy'
run_phase reconcile_unknown_missing
expect 'content of an ambiguous message without a copy' "$(stored 'Unknown copy')" 'true true'
run_phase reconcile_resent
run_phase reconcile_relayed
# Move the clock while a lookup is waiting for the paused server: its outdated result must not hold up the next one.
docker pause "$project-server" >/dev/null
as_owner <<'SQL'
UPDATE submission SET reconcile_next=clock_timestamp() WHERE subject='Never saved';
SQL
for _ in $(seq 1 30); do
    waiting=$(submission_row 'Never saved' 'coalesce(lease_until > clock_timestamp(), false)')
    [ "$waiting" = f ] || break
    sleep 1
done
expect 'a lookup waiting for the server' "$waiting" t
close_window 'Never saved'
docker unpause "$project-server" >/dev/null
run_phase reconcile_relayed_missing
expect 'content of a delivered message without a copy' "$(stored 'Never saved')" 'false false'
echo 'PASS finished searches of delivered messages keep no content; an ambiguous message keeps it for a resend'
run_phase reconcile_offline_send
docker pause "$project-server" >/dev/null
failures=0
for _ in $(seq 1 60); do
    failures=$(submission_row 'Server offline' reconcile_failures)
    [ "$failures" = 0 ] || break
    sleep 3
done
expect 'connection failures' "$failures" 1
expect 'the wait after one connection failure' "$(submission_row 'Server offline' "reconcile_next - clock_timestamp() BETWEEN interval '30 seconds' AND interval '60 seconds'")" t
as_owner <<'SQL'
UPDATE submission SET reconcile_since=clock_timestamp() - interval '8 days', reconcile_next=clock_timestamp() WHERE subject='Server offline';
SQL
for _ in $(seq 1 60); do
    ended=$(submission_row 'Server offline' "status || ' ' || sent_copy")
    [ "$ended" = 'relayed pending' ] || break
    sleep 3
done
expect 'a search without a connection for a week' "$ended" 'relayed missing'
docker unpause "$project-server" >/dev/null
echo 'PASS a connection failure waits a minute before the next attempt, and a week without a connection ends the search'
run_phase reconcile_refused
# PRD 0063: a retry sends the version that failed, and only while its draft is unchanged.
run_phase retry_failed
expect 'content of the attempt replaced by sending from another account' \
    "$(submission_row 'Retry moved' "status || ' ' || (raw IS NOT NULL OR copy IS NOT NULL)" | sort | tr '\n' ' ')" 'cancelled false relayed false '
as_owner <<'SQL'
UPDATE submission SET draft_revision=NULL WHERE subject='Retry legacy';
SQL
run_phase retry_unrecorded
docker pause "$project-server" >/dev/null
run_phase retry_locked
# A draft that is being edited while its message is delivered. Mail no longer allows it, but earlier versions did.
as_owner <<'SQL'
UPDATE draft SET state='editing' WHERE subject='Retry editing';
SQL
docker unpause "$project-server" >/dev/null
# Only a message whose attempt has ended is queued again, and the paused server decides how long that takes: a few seconds.
# A minute is far more than a loaded machine needs, and longer is a fault of Mail.
unpaused=$SECONDS
await_state 'the attempts at the paused server to end' holds "NOT EXISTS (SELECT FROM submission WHERE subject LIKE 'Retry %' AND status='sending')"
echo "WAITED $((SECONDS - unpaused)) s for the attempts at the paused server to end"
[ "$((SECONDS - unpaused))" -le 60 ] || { echo 'FAIL the attempts at the paused server ended more than a minute after it was back'; exit 1; }
as_owner <<'SQL'
UPDATE submission SET not_before=clock_timestamp() WHERE status='queued';
SQL
run_phase retry_delivered
docker restart "$project-relay" >/dev/null
run_phase retry_found
as_owner <<'SQL'
CREATE FUNCTION refuse_reopening() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$;
CREATE TRIGGER refuse_reopening BEFORE UPDATE ON draft FOR EACH ROW WHEN (NEW.state='editing' AND OLD.state='submitted') EXECUTE FUNCTION refuse_reopening();
SQL
run_phase retry_interrupted
as_owner <<'SQL'
DROP TRIGGER refuse_reopening ON draft;
DROP FUNCTION refuse_reopening();
UPDATE submission SET lease_until=clock_timestamp() WHERE subject='Retry interrupted';
SQL
run_phase retry_recovered
# The upgrade of rows that earlier versions left behind: migration 0009 itself, in a transaction that is rolled back.
upgraded=$({ cat <<'SQL'
BEGIN;
ALTER TABLE submission DROP COLUMN draft_revision;
CREATE TEMP TABLE old ON COMMIT DROP AS SELECT *, gen_random_uuid() AS draft FROM (VALUES
    ('sent elsewhere','submitted','failed','relayed'), ('sent, draft gone',NULL,'failed','relayed'), ('unknown elsewhere','submitted','failed','unknown'),
    ('locked','submitted','failed',NULL), ('discarded',NULL,'failed',NULL), ('retrying','editing','queued',NULL)) v(name,state,first,second);
INSERT INTO draft (organization,actor,id,account_id,message_id,subject,state)
    SELECT a.organization,a.actor,old.draft,a.id,old.draft||'@example.test','Upgrade '||name,state FROM old, account a WHERE a.email='grace@example.test' AND state IS NOT NULL;
INSERT INTO submission (organization,actor,id,account_id,draft_id,message_id,subject,envelope_from,envelope_to,raw,copy,status)
    SELECT a.organization,a.actor,gen_random_uuid(),a.id,old.draft,old.draft||'@example.test',old.name||CASE WHEN n=1 THEN ' 1' ELSE ' 2' END,a.email,'{bob@example.test}','x','x',CASE WHEN n=1 THEN first ELSE second END
    FROM old CROSS JOIN generate_series(1,2) n JOIN account a ON a.email=CASE WHEN n=1 THEN 'grace@example.test' ELSE 'alice@example.test' END
    WHERE n=1 OR second IS NOT NULL;
SQL
cat "$tests/../migrations/0009_retry_keeps_drafts.sql"
cat <<'SQL'
SELECT 'row '||s.subject||': '||s.status||' '||(raw IS NOT NULL)||' '||coalesce(s.draft_revision::text,'none')||' '
    ||coalesce(d.state||CASE WHEN d.message_id=s.message_id THEN '' ELSE ' renamed' END,'no draft')
    FROM submission s JOIN old ON old.draft=s.draft_id LEFT JOIN draft d ON d.id=s.draft_id ORDER BY s.subject COLLATE "C";
ROLLBACK;
SQL
} | as_owner | grep '^row ')
expect 'rows after the upgrade' "$upgraded" "row discarded 1: failed true none no draft
row locked 1: failed true none editing
row retrying 1: queued true none editing renamed
row sent elsewhere 1: cancelled false none no draft
row sent elsewhere 2: relayed true none no draft
row sent, draft gone 1: cancelled false none no draft
row sent, draft gone 2: relayed true none no draft
row unknown elsewhere 1: cancelled false none submitted
row unknown elsewhere 2: unknown true none submitted"
echo 'PASS the upgrade cancels failed attempts of messages that were sent from another account, unlocks interrupted drafts and keeps edited ones apart'
# PRD 0067 B-14: existing preferences keep their values. Every migration up to 0011 builds the schema of the version before
# the settings levels in this session's temporary schema, rows are stored as that version left them, and the migrations
# from 0012 on run over them, in a transaction that is rolled back.
before_levels() { [[ "$(basename "$1")" < 0012 ]]; }
kept=$({ cat <<'SQL'
BEGIN;
-- Every table of the migrations below is made in this session's temporary schema and is gone with the transaction.
SET LOCAL search_path TO pg_temp;
SQL
for migration in "$tests"/../migrations/*.sql; do if before_levels "$migration"; then cat "$migration"; echo; fi; done
cat <<'SQL'
-- Rows as a version before PRD 0067 left them (schema 0011): two members' preferences, accounts with and without a
-- retention period, rules, and a cached message.
INSERT INTO account (organization,actor,id,display_name,email,provider,imap_host,imap_port,imap_security,smtp_host,smtp_port,smtp_security,username,retention_days) VALUES
    ('org-old','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-0000000000a1','Old One','one@old.test','fixture','mail',993,'tls','mail',465,'tls','one@old.test',3650),
    ('org-old','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-0000000000a2','Old Two','two@old.test','fixture','mail',993,'tls','mail',465,'tls','two@old.test',NULL),
    ('org-old','00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-0000000000a3','Old Three','three@old.test','fixture','mail',993,'tls','mail',465,'tls','three@old.test',7);
INSERT INTO preference (organization,actor,revision,value) VALUES
    ('org-old','00000000-0000-4000-8000-000000000001',7,'{"markRead": false, "advanceAfterAction": false, "undoSeconds": 30, "notifications": true,
        "defaultAccount": "00000000-0000-4000-8000-0000000000a2", "signatures": [{"id": "00000000-0000-4000-8000-0000000000b1", "name": "Old", "text": "SYNTHETIC OLD SIGNATURE"}],
        "accountSignatures": {"*": "00000000-0000-4000-8000-0000000000b1"}, "templates": [{"id": "00000000-0000-4000-8000-0000000000c1", "name": "Old", "subject": "Old", "html": "<p>Old</p>"}]}'),
    ('org-old','00000000-0000-4000-8000-000000000002',1,'{"markRead": true, "advanceAfterAction": true, "undoSeconds": 0, "notifications": false,
        "defaultAccount": null, "signatures": [], "accountSignatures": {}, "templates": []}');
INSERT INTO rule_set (account_id,revision,rules) VALUES ('00000000-0000-4000-8000-0000000000a1',3,
    '[{"id": "00000000-0000-4000-8000-0000000000d1", "name": "Old rule", "enabled": true, "matching": "all", "conditions": [{"field": "from", "op": "is", "value": "x@spam.test"}], "actions": {"star": true}}]');
INSERT INTO folder (account_id,id,name,display_name,role) VALUES ('00000000-0000-4000-8000-0000000000a1','00000000-0000-4000-8000-0000000000f1','INBOX','Inbox','inbox');
INSERT INTO message (account_id,folder_id,id,uidvalidity,uid,thread_key,subject,from_address,sent_at,body_state) VALUES
    ('00000000-0000-4000-8000-0000000000a1','00000000-0000-4000-8000-0000000000f1','00000000-0000-4000-8000-0000000000e1',1,1,'t','Old message','x@spam.test',clock_timestamp() - interval '3000 days','cached');
INSERT INTO message_body (message_id,raw) VALUES ('00000000-0000-4000-8000-0000000000e1','old');
CREATE TEMP TABLE before_preference ON COMMIT DROP AS SELECT organization, actor, revision, value::text AS value FROM preference;
CREATE TEMP TABLE before_account ON COMMIT DROP AS SELECT id, revision, retention_days FROM account;
CREATE TEMP TABLE before_rules ON COMMIT DROP AS SELECT account_id, revision, rules::text AS rules FROM rule_set;
SQL
for migration in "$tests"/../migrations/*.sql; do if ! before_levels "$migration"; then cat "$migration"; echo; fi; done
cat <<'SQL'
SELECT 'row preferences: ' || (SELECT count(*) FROM preference) || ' kept, ' || (SELECT count(*) FROM preference p JOIN before_preference b
        ON b.organization=p.organization AND b.actor=p.actor AND b.revision=p.revision AND b.value=p.value::text) || ' unchanged';
SELECT 'row values of ' || right(actor::text, 1) || ': ' || concat_ws(' ', value->>'markRead', value->>'advanceAfterAction', value->>'undoSeconds', value->>'notifications',
        coalesce(right(value->>'defaultAccount', 2), 'none'), jsonb_array_length(value->'signatures'), jsonb_array_length(value->'templates')) FROM preference ORDER BY actor;
SELECT 'row accounts: ' || (SELECT count(*) FROM account a JOIN before_account b ON b.id=a.id AND b.revision=a.revision AND b.retention_days IS NOT DISTINCT FROM a.retention_days)
    || ' unchanged, days ' || (SELECT string_agg(coalesce(retention_days::text, 'none'), ' ' ORDER BY email) FROM account);
SELECT 'row rules: ' || (SELECT count(*) FROM rule_set r JOIN before_rules b ON b.account_id=r.account_id AND b.revision=r.revision AND b.rules=r.rules::text) || ' unchanged';
-- Nothing is set at any level after the upgrade, so nothing limits, blocks or overrides what a member had.
SELECT 'row levels: ' || (SELECT string_agg(concat_ws(' ', level, quote_literal(organization), revision, blocked_senders_set, domains_set, coalesce(retention_max::text, 'none'),
        coalesce(notifications::text, 'none'), notifications_locked), '; ') FROM level_setting) || ', entries ' || (SELECT count(*) FROM level_entry)
    || ', personal ' || (SELECT count(*) FROM personal_setting) || '+' || (SELECT count(*) FROM personal_blocked_sender);
SELECT 'row messages: ' || (SELECT concat_ws(' ', count(*), count(*) FILTER (WHERE blocked), count(*) FILTER (WHERE junk_tried_at IS NOT NULL), count(*) FILTER (WHERE rules_applied),
        count(*) FILTER (WHERE body_state='cached')) FROM message) || ', bodies ' || (SELECT count(*) FROM message_body);
-- The retention job's own condition (src/sync.rs): only the member's own choice counts while no level has a limit.
SELECT 'row content past its period: ' || (SELECT count(*) FROM message m JOIN account a ON a.id=m.account_id
        LEFT JOIN level_setting s ON s.level='server' AND s.organization='' LEFT JOIN level_setting o ON o.level='organization' AND o.organization=a.organization
    WHERE m.sent_at < clock_timestamp() - make_interval(days => least(a.retention_days, s.retention_max, o.retention_max)));
ROLLBACK;
SQL
} | as_owner | grep '^row ')
expect 'the rows of an earlier version after the settings migrations' "$kept" "row preferences: 2 kept, 2 unchanged
row values of 1: false false 30 true a2 1 1
row values of 2: true true 0 false none 0 0
row accounts: 3 unchanged, days 3650 7 none
row rules: 1 unchanged
row levels: server '' 0 f f none none f, entries 0, personal 0+0
row messages: 1 0 0 1 1, bodies 1
row content past its period: 0"
echo 'PASS the settings migrations left existing preferences, retention periods and rules as they were, set nothing at any level, blocked no existing message and removed no downloaded content (B-14)'
# PRD 0064: requests and the delivery worker use the same send permission.
run_phase authority_table
run_phase authority_withdrawn
expect 'the audited outcome of the refused message' "$(as_owner <<'SQL'
SELECT outcome FROM mail_audit WHERE action='submission.outcome' AND target=(SELECT id FROM submission WHERE subject='Authority scheduled');
SQL
)" failed
docker stop "$project-mail" >/dev/null
as_owner <<'SQL'
UPDATE submission SET status='queued', error_code=NULL, not_before=clock_timestamp() - interval '90 days' WHERE subject='Authority scheduled';
UPDATE draft SET state='submitted' WHERE subject='Authority scheduled';
SQL
docker start "$project-mail" >/dev/null
run_phase authority_stuck
# A refusal and its audit entry are recorded together, in one transaction (since PRD 0098). While the entry can't be written
# every attempt is undone as a whole: the message waits as before, its draft stays closed, and the worker tries again. The
# sequence counts the attempts, because a number that was taken from it stays taken when the transaction is undone.
refusals() { as_owner <<'SQL'
SELECT count(*) FROM mail_audit WHERE action='submission.outcome' AND outcome='failed' AND target=(SELECT id FROM submission WHERE subject='Authority scheduled');
SQL
}
refusal() { submission_row 'Authority scheduled' "concat_ws(' ', status, coalesce(error_code,'none'), attempts, (SELECT state FROM draft WHERE id=draft_id))"; }
audited=$(refusals)
as_owner <<'SQL'
CREATE SEQUENCE refused_audit;
CREATE FUNCTION refuse_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM nextval('refused_audit'); RAISE EXCEPTION 'injected failure'; END $$;
CREATE TRIGGER refuse_audit BEFORE INSERT ON mail_audit FOR EACH ROW WHEN (NEW.outcome='failed') EXECUTE FUNCTION refuse_audit();
UPDATE account SET shared='none' WHERE email='grace@example.test';
DELETE FROM account_grant WHERE account_id=(SELECT id FROM account WHERE email='grace@example.test');
UPDATE draft SET state='submitted' WHERE id=(SELECT draft_id FROM submission WHERE subject='Authority scheduled');
UPDATE submission SET status='queued', error_code=NULL, attempts=0 WHERE subject='Authority scheduled';
SQL
tried() { echo 'SELECT is_called AND last_value >= 2 FROM refused_audit' | as_owner; }
for _ in $(seq 1 60); do [ "$(tried)" != t ] || break; sleep .5; done
expect 'a refusal that cannot be audited' "$(refusal), $(refusals) entries" "queued none 0 submitted, $audited entries"
expect 'that the worker tried the refusal more than once' "$(tried)" t
as_owner <<'SQL'
DROP TRIGGER refuse_audit ON mail_audit;
DROP FUNCTION refuse_audit();
DROP SEQUENCE refused_audit;
SQL
for _ in $(seq 1 60); do [ "$(submission_row 'Authority scheduled' status)" != failed ] || break; sleep .5; done
expect 'the refusal once it can be audited' "$(refusal), $(refusals) entries" "failed SEND_NOT_PERMITTED 0 editing, $((audited + 1)) entries"
echo 'PASS a refusal and its audit entry are recorded together or not at all'
run_phase authority_revoked
# The delivery is held at the relay, before its body, until the gate is opened: so the authorization is expired while
# the delivery is under way whatever the time this takes, and not within the seconds of a fixed delay (which a slow
# machine outlasts: the message then goes out before the expiry, rightly, and this check fails without a fault).
run_phase authority_expiring
expect 'the delivery that is held while its authorization expires' "$(as_owner <<'SQL'
UPDATE actor_access x SET authorized_at=clock_timestamp() - interval '31 days' FROM submission s WHERE s.subject='Authority expiring' AND x.actor=s.actor;
SELECT status || ' ' || phase || ' ' || (SELECT count(*) FROM actor_access x WHERE x.actor=s.actor AND x.authorized_at < clock_timestamp() - interval '30 days')
    FROM submission s WHERE s.subject='Authority expiring';
SQL
)" 'sending connecting 1'
run_phase authority_passed
sleep 12
expect 'a message whose authorization expired during its delivery' "$(submission_row 'Authority expiring' "status || ' ' || attempts || ' ' || phase")" 'queued 0 none'
run_phase authority_resumed
for expired in s.actor account.actor; do
    run_phase authority_waiting
    as_owner <<SQL
UPDATE actor_access x SET authorized_at=clock_timestamp() - interval '31 days' FROM submission s JOIN account ON account.id=s.account_id
    WHERE s.subject='Authority waiting' AND s.status='queued' AND x.actor=$expired;
SQL
    sleep 20
    expect "a due message while the authorization of $expired is expired" \
        "$(submission_row 'Authority waiting' "status || ' ' || attempts" | grep -c '^queued 0$')" 1
    run_phase authority_renewed
done
. "$tests/limits.sh"
. "$tests/first-sync.sh"
. "$tests/background-access.sh"
# PRD 0065: deliveries run independently, protected by claims. Shorter limits keep the checks short.
# A synchronization that is running when Mail is killed keeps its account for up to two minutes, or for as long as a test
# says. The checks of deliveries are not about that, so the claims of a Mail that no longer runs are dropped.
forget_syncs() { as_owner <<'SQL'
UPDATE account SET sync_claim=NULL, sync_lease_until=NULL, sync_requested=true WHERE sync_lease_until IS NOT NULL;
SQL
}
docker rm -f "$project-mail" >/dev/null
forget_syncs
start_mail mail -e FP_MAIL_TEST_CLAIM_SECONDS=20
run_phase isolation_setup
run_phase isolation_stalled
run_phase isolation_refused
run_phase isolation_limits
run_phase isolation_refused_late
# The claim is replaced while the worker waits to record a refusal: another transaction holds the account's row until it
# sees the new claim, and a second more.
run_phase isolation_superseded_send
as_owner >/dev/null <<'SQL' &
BEGIN;
SELECT FROM account WHERE email='grace@example.test' FOR UPDATE;
DO $$ DECLARE was uuid := (SELECT claim FROM submission WHERE subject='Isolation superseded');
BEGIN
    FOR i IN 1..300 LOOP
        PERFORM pg_sleep(0.2);
        IF (SELECT claim FROM submission WHERE subject='Isolation superseded') IS DISTINCT FROM was THEN
            PERFORM pg_sleep(1);
            RETURN;
        END IF;
    END LOOP;
    RAISE EXCEPTION 'the claim was not replaced within 60 seconds';
END $$;
COMMIT;
SQL
holder=$!
await_state 'the held row of the account' holds "NOT EXISTS (SELECT FROM account WHERE email='grace@example.test' FOR UPDATE SKIP LOCKED)"
run_phase isolation_superseded_refuse
sleep 2
await_state 'a worker to wait for the held row' holds "EXISTS (SELECT FROM pg_locks WHERE NOT granted AND locktype IN ('transactionid','tuple'))"
as_owner <<'SQL'
UPDATE submission SET claim=gen_random_uuid(), lease_until=clock_timestamp() + interval '25 seconds' WHERE subject='Isolation superseded' AND status='sending';
SQL
wait "$holder" || { echo 'FAIL the account was not held until the claim was replaced' >&2; exit 1; }
sleep 2
expect 'the account and the message after a superseded refusal' "$(as_owner <<'SQL'
SELECT a.status <> 'credentials', s.status, s.attempts, s.error_code IS NULL, s.claim IS NOT NULL FROM submission s JOIN account a ON a.id=s.account_id
    WHERE s.subject='Isolation superseded';
SQL
)" 't|sending|1|t|t'
run_phase isolation_superseded
run_phase isolation_outage_send
compose pause postgres >/dev/null 2>&1
sleep 15
compose unpause postgres >/dev/null 2>&1
run_phase isolation_outage
# Another replica finishes, puts off or loses the authority for a Sent-copy lookup while this one looks for work. It holds
# the row, whose committed version becomes due meanwhile. The lookup must not be made with what the row said before.
raced() { as_owner >/dev/null <<SQL
UPDATE submission SET status='relayed', sent_copy='pending', reconcile_since=clock_timestamp(), reconcile_next=clock_timestamp() + interval '2 seconds',
    reconcile_failures=3, claim=NULL, lease_until=NULL WHERE subject='Isolation steady 0';
BEGIN;
UPDATE submission SET $1 WHERE subject='Isolation steady 0';
${2:-}
SELECT pg_sleep(7);
COMMIT;
SELECT pg_sleep(5);
SQL
}
raced "sent_copy='reconciled'"
expect 'a lookup that another replica finished' "$(submission_row 'Isolation steady 0' "sent_copy || ' ' || reconcile_failures")" 'reconciled 3'
raced "reconcile_next=clock_timestamp() + interval '1 hour'"
expect 'a lookup that another replica put off' "$(submission_row 'Isolation steady 0' "(reconcile_next > clock_timestamp() + interval '50 minutes') || ' ' || reconcile_failures")" 'true 3'
raced "reconcile_failures=3" "UPDATE actor_access SET denied_at=clock_timestamp() WHERE actor=(SELECT actor FROM account WHERE email='steady@example.test');"
expect 'a lookup without background authorization' "$(submission_row 'Isolation steady 0' "(reconcile_next < clock_timestamp()) || ' ' || reconcile_failures")" 'true 3'
run_phase isolation_renew
sleep 5
expect 'the lookup after the authorization was renewed' "$(submission_row 'Isolation steady 0' reconcile_failures)" 0
echo 'PASS a Sent-copy lookup that another replica finished or put off, or whose authorization was withdrawn, was not made'
run_phase isolation_claims_send
# Both must still be before their body, or taking the claim away says nothing. The gate is opened at once after that: the
# first message then asks for its body with the claim it lost, mostly before the worker's next renewal finds the loss too.
expect 'the deliveries whose claim was taken away before the body' "$(as_owner <<'SQL'
WITH taken AS (UPDATE submission SET claim=gen_random_uuid(), lease_until=clock_timestamp() + interval '25 seconds'
    WHERE subject IN ('Isolation guard','Isolation lost') AND status='sending' AND phase='connecting' RETURNING 1) SELECT count(*) FROM taken;
SQL
)" 2
docker exec "$project-relay" python -c 'from urllib.request import urlopen; urlopen("http://localhost:3080/pass", timeout=10)'
run_phase isolation_claims
run_phase isolation_kill_send
docker kill "$project-mail" >/dev/null
forget_syncs
expect 'the phases in which the worker was killed' "$(as_owner <<'SQL' | tr '\n' ' '
SELECT phase FROM submission WHERE subject LIKE 'Isolation killed %' ORDER BY subject;
UPDATE submission SET lease_until=clock_timestamp() WHERE subject LIKE 'Isolation killed %';
SQL
)" 'data connecting '
docker start "$project-mail" >/dev/null
run_phase isolation_killed
docker rm -f "$project-mail" >/dev/null
forget_syncs
start_mail mail -e FP_MAIL_TEST_CLAIM_SECONDS=20 -e FP_MAIL_TEST_ENVELOPE_SECONDS=15
run_phase isolation_envelope
run_phase replicas_send
start_mail replica -e FP_MAIL_TEST_CLAIM_SECONDS=20
run_phase replicas_part
docker kill "$project-replica" >/dev/null
sleep 2
expect 'both replicas delivered at most one message per account at a time' "$(as_owner <<'SQL'
SELECT count(*) FROM (SELECT account_id FROM submission WHERE status='sending' GROUP BY account_id HAVING count(*) > 1) x;
SQL
)" 0
# Whatever the killed replica was transmitting keeps its claim, and its account waiting, for six minutes. Then it is
# unknown and is not sent again. The other replica's bodies take far less than five seconds.
sleep 5
as_owner <<'SQL'
UPDATE submission SET lease_until=clock_timestamp() WHERE status='sending' AND phase='data' AND updated_at < clock_timestamp() - interval '5 seconds';
SQL
run_phase replicas_done
sleep 20
expect 'unfinished messages after the killed replica' "$(as_owner <<'SQL'
SELECT count(*) FROM submission WHERE subject LIKE 'Replica %' AND status NOT IN ('relayed','unknown');
SQL
)" 0
run_phase replicas_done
docker rm -f "$project-replica" "$project-mail" >/dev/null
forget_syncs
# Synchronizations are protected by claims as well. The claim is short, so that a synchronization can outlast it while
# its IMAP session waits for less than 30 seconds: GreenMail ends a session that has been quiet for longer.
start_mail mail -e FP_MAIL_TEST_CLAIM_SECONDS=9
crash_account() { as_owner <<SQL
SELECT $1 FROM account WHERE email='crash@example.test';
SQL
}
# rules_blocked_for SUBJECT SQL: the rules are locked until a synchronization has stored the message with this subject and
# waits for them. Then the statement runs, which must change a row. After a fixed time it would change nothing on a slow
# machine, and the phases after it would test something else.
rules_blocked_for() { as_owner >/dev/null <<SQL
BEGIN;
LOCK TABLE rule_set IN ACCESS EXCLUSIVE MODE;
DO \$\$ BEGIN
    FOR i IN 1..450 LOOP
        IF EXISTS (SELECT FROM message m JOIN folder f ON f.id=m.folder_id JOIN account a ON a.id=m.account_id
                WHERE a.email='crash@example.test' AND f.role='inbox' AND m.subject='$1' AND NOT m.rules_applied)
            AND EXISTS (SELECT FROM pg_locks WHERE relation='rule_set'::regclass AND NOT granted) THEN
            $2
            IF NOT FOUND THEN RAISE EXCEPTION 'FAIL the statement for "$1" changed no row'; END IF;
            RETURN;
        END IF;
        PERFORM pg_sleep(0.2);
    END LOOP;
    RAISE EXCEPTION 'FAIL no synchronization stored "$1" and waited for the rules within 90 seconds';
END \$\$;
COMMIT;
SQL
}
run_phase sync_crash_start
docker kill "$project-mail" >/dev/null
expect 'the account of a killed synchronization' "$(crash_account "status, sync_claim IS NOT NULL")" 'syncing|t'
docker start "$project-mail" >/dev/null
run_phase sync_crashed
# The rules stay locked until the check is done, however long the steps take on a loaded machine.
as_owner >/dev/null 2>&1 <<'SQL' &
BEGIN;
LOCK TABLE rule_set IN ACCESS EXCLUSIVE MODE;
SELECT pg_sleep(600);
SQL
holder=$!
rules_locked() { [ "$(level_locks rule_set "l.mode='AccessExclusiveLock' AND l.granted")" = 1 ]; }
sync_waits() { [ "$(level_locks rule_set 'NOT l.granted')" != 0 ] && [ -n "$(crash_account sync_claim)" ]; }
await_state 'the lock on the rules' rules_locked
run_phase sync_request
await_state 'the synchronization to wait for the rules' sync_waits
claim=$(crash_account sync_claim)
sleep 12
expect 'the claim of a long synchronization' "$(crash_account "sync_claim='$claim', sync_lease_until > clock_timestamp()")" 't|t'
as_owner >/dev/null <<'SQL'
SELECT pg_terminate_backend(l.pid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation
    WHERE c.relname='rule_set' AND l.mode='AccessExclusiveLock' AND l.granted AND l.pid <> pg_backend_pid();
SQL
wait "$holder" || true
run_phase sync_kept
rules_blocked_for 'Sync rule lost' "UPDATE account SET sync_claim=gen_random_uuid(), sync_lease_until=clock_timestamp() + interval '25 seconds' WHERE email='crash@example.test';" &
holder=$!
await_state 'the lock on the rules' rules_locked
run_phase sync_request
wait "$holder"
sleep 5
run_phase sync_lost
expect 'an account that another synchronization took over' "$(crash_account "status, sync_claim IS NOT NULL, sync_lease_until > clock_timestamp(),
    (SELECT rules_applied FROM message m WHERE m.account_id=account.id AND subject='Sync rule lost')")" 'syncing|t|t|f'
run_phase sync_taken_over
# Another synchronization takes the claim while the COPY of a move without MOVE is outstanding.
run_phase sync_move_start
as_owner >/dev/null <<SQL
UPDATE account SET sync_claim=gen_random_uuid(), sync_lease_until=clock_timestamp() + interval '20 seconds' WHERE email='crash@example.test';
SQL
run_phase sync_move_lost
run_phase sync_move_revalidated
run_phase sync_move_finished
# A pass recorded its move and stopped before the COPY.
rules_blocked_for 'Sync move twin' "UPDATE message SET move_target=(SELECT id FROM folder WHERE name='Moved' AND account_id=message.account_id) WHERE subject='Sync move twin';" &
holder=$!
await_state 'the lock on the rules' rules_locked
run_phase sync_twin_start
run_phase sync_request
wait "$holder"
run_phase sync_twin_kept
rules_blocked_for 'Sync move crowd' "UPDATE message SET move_target=(SELECT id FROM folder WHERE name='Moved' AND account_id=message.account_id) WHERE subject='Sync move crowd';" &
holder=$!
await_state 'the lock on the rules' rules_locked
run_phase sync_crowd_start
run_phase sync_request
wait "$holder"
run_phase sync_crowd_kept
# PRD 0067: blocked mail is moved, and Junk created, only by the holder of the claim.
run_phase blocking_lost_send
rules_blocked_for 'Blocked claim lost' "UPDATE account SET sync_claim=gen_random_uuid(), sync_lease_until=clock_timestamp() + interval '25 seconds' WHERE email='crash@example.test';" &
holder=$!
await_state 'the lock on the rules' rules_locked
run_phase sync_request
wait "$holder"
sleep 5
run_phase blocking_lost
expect 'blocked mail after a lost claim' "$(as_owner <<'SQL'
SELECT blocked, rules_applied FROM message WHERE subject='Blocked claim lost';
SQL
)" 't|f'
run_phase blocking_taken_over
docker rm -f "$project-mail" >/dev/null
forget_syncs
start_mail
run_phase restarted
# Background permission withdrawal: a validly signed denied request stops background work.
run_authority install-policy mail-test org-first "$revision" /fixture/policy-org-first-revoked
run_phase withdrawn
# Mail has just started, so a synchronization can be running. It may finish within the promised five seconds.
sleep 5
before=$(as_owner <<'SQL'
UPDATE account SET sync_requested=true, next_sync_at=clock_timestamp() WHERE email='alice@example.test';
SELECT coalesce(last_sync_at::text,'none') FROM account WHERE email='alice@example.test';
SQL
)
sleep 15
after=$(as_owner <<'SQL'
SELECT coalesce(last_sync_at::text,'none')||' '||sync_requested FROM account WHERE email='alice@example.test';
SQL
)
[ "$after" = "$(echo "$before" | tail -1) true" ] || { echo "FAIL background sync continued after withdrawal: $before / $after"; exit 1; }
echo 'PASS background synchronization stopped after permission withdrawal'
run_authority install-policy mail-test org-first "$((revision + 1))" /fixture/policy-org-first
run_phase reinstated
if echo "DELETE FROM mail_audit;" | as_runtime >/dev/null 2>&1; then echo "FAIL runtime role deleted audit records"; exit 1; fi
if echo "SELECT 1;" | as_runtime fp_authorization >/dev/null 2>&1; then echo "FAIL runtime role reached another service database"; exit 1; fi
[ "$(as_owner <<'SQL'
SELECT count(*) FROM account WHERE position(convert_to('alice-secret','UTF8') in sealed_credential) > 0
    OR position(convert_to('erin-renewed','UTF8') in sealed_credential) > 0;
SQL
)" = 0 ] || { echo "FAIL plaintext credential stored"; exit 1; }
[ "$(as_owner <<'SQL'
SELECT count(*) FROM mail_audit WHERE action ~ '@|secret' OR outcome ~ '@|secret';
SQL
)" = 0 ] || { echo "FAIL audit contains content"; exit 1; }
for statement in 'ALTER TABLE level_setting ADD COLUMN extra integer' 'DROP TABLE level_entry' 'CREATE TABLE level_other (id integer)' \
    'ALTER TABLE level_setting DROP CONSTRAINT level_setting_check'; do
    if echo "$statement;" | as_runtime >/dev/null 2>&1; then echo "FAIL the runtime role changed the schema: $statement"; exit 1; fi
done
[ "$(echo "SELECT count(*) FROM level_setting WHERE level='server';" | as_runtime)" = 1 ] || { echo 'FAIL the runtime role can not read the settings levels'; exit 1; }
echo 'PASS the runtime role reads and writes the settings levels and can not change their schema'
echo 'PASS independent PostgreSQL ownership, append-only audit, sealed credentials and content-free audit'
[ "$(as_owner <<'SQL'
SELECT count(*) FROM mail_audit WHERE action IN ('scheduling.submit','scheduling.resubmit');
SQL
)" -ge 6 ] || { echo "FAIL scheduling operations were not audited"; exit 1; }
echo 'PASS scheduling submissions and resubmissions audited with identifiers and outcomes only'
[ "$(as_owner <<'SQL'
SELECT count(*) FROM mail_audit WHERE action='settings.personal.update' AND target IS NULL AND outcome='success';
SQL
)" = 44 ] || { echo "FAIL personal settings writes were not audited once each"; exit 1; }
echo 'PASS each personal settings write audited once, without its entries; retries were not'
if [ "$provider" = engine-a ]; then
    listed=$(sed -E '/^(#|[[:space:]]*$)/d; s/[[:space:]].*//' tests/engine-a/greenmail-only.txt | sort -u)
    met=$(docker run --rm --network none -v "$root/client:/fixture:ro" --entrypoint sh "$postgres" -c 'sort -u /fixture/greenmail-only-met 2>/dev/null')
    [ "$listed" = "$met" ] || { echo "FAIL the cases left out with Engine A are not the ones listed in tests/engine-a/greenmail-only.txt:"; diff <(echo "$listed") <(echo "$met") || true; exit 1; }
    # Everything the transport took was delivered, and every change of the mailboxes was made.
    left=$(engine settle) || { echo "FAIL the transport still holds $left messages after the suite"; exit 1; }
    if docker logs "$project-server" 2>&1 | grep '^PROVIDER FAIL'; then echo 'FAIL Engine A did not make a change of the mailboxes'; exit 1; fi
    engine leases
    echo "PASS PRD 0093 E-11: the service suite ran against hosted mailboxes on Engine A; left out, each with its reason in tests/engine-a/greenmail-only.txt: $(paste -sd' ' <<<"$met")"
fi
echo 'PASS Mail verification'
