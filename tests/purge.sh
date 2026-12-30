#!/usr/bin/env bash
# maintenance/purge.sql against every migration: it deletes all rows of one organization and no other row, and refuses what it
# cannot delete completely. PostgreSQL runs in a container of its own, without a network.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
postgres=postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
work=$(mktemp -d)
name="fp-mail-purge-$$"
trap 'docker rm -fv "$name" >/dev/null 2>&1 || true; rm -rf -- "$work"' EXIT
fail() { echo "FAIL $*" >&2; exit 1; }
docker run -d --name "$name" --network none --memory 512m -e POSTGRES_HOST_AUTH_METHOD=trust "$postgres" >/dev/null
as() { docker exec -i "$name" psql -X -Atq -v ON_ERROR_STOP=1 -U "$1" -d "${2:-fp_mail}"; }
# The image starts PostgreSQL once without TCP to prepare it. Only the server that stays listens on TCP.
for _ in $(seq 120); do docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres && break; sleep 1; done
as postgres postgres <<'SQL'
CREATE ROLE fp_mail_m LOGIN;
CREATE ROLE fp_mail_r LOGIN;
CREATE ROLE fp_mail_purge LOGIN;
CREATE DATABASE fp_mail OWNER fp_mail_m;
SQL
as fp_mail_m <<'SQL'
ALTER DEFAULT PRIVILEGES GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO fp_mail_r;
CREATE TABLE _sqlx_migrations (version bigint PRIMARY KEY);
SQL
for migration in migrations/*.sql; do as fp_mail_m <"$migration" >/dev/null; done
as fp_mail_m <maintenance/purge.sql
as fp_mail_m <<'SQL'
GRANT USAGE ON SCHEMA fp_retained TO fp_mail_purge;
GRANT EXECUTE ON FUNCTION fp_retained.purge(text, text, text, text) TO fp_mail_purge;
INSERT INTO fp_retained.mail_scope (organization, scope_id) VALUES ('org-first', 'scope-first'), ('org-second', 'scope-second');
SQL

# One row or more in every table that is purged. The number tells the identifiers of the two organizations apart.
fill() {
    { printf "\\set org '%s'\n\\set n %s\n" "$1" "$2"; cat <<'SQL'
SELECT format('00000000-0000-4000-800%s-000000000001', :n) AS actor, format('00000000-0000-4000-800%s-000000000002', :n) AS account,
    format('00000000-0000-4000-800%s-000000000003', :n) AS folder, format('00000000-0000-4000-800%s-000000000004', :n) AS message,
    format('00000000-0000-4000-800%s-000000000007', :n) AS mailbox, format('00000000-0000-4000-800%s-000000000008', :n) AS route,
    format('00000000-0000-4000-800%s-000000000009', :n) AS routed, format('00000000-0000-4000-800%s-00000000000a', :n) AS delivery,
    format('00000000-0000-4000-800%s-000000000005', :n) AS draft, format('00000000-0000-4000-800%s-000000000006', :n) AS submission \gset
BEGIN;
INSERT INTO account (organization, actor, id, display_name, email, provider, imap_host, imap_port, imap_security, smtp_host, smtp_port, smtp_security, username)
    VALUES (:'org', :'actor', :'account', 'Test', 'test@example.test', 'custom', 'imap.example.test', 993, 'tls', 'smtp.example.test', 465, 'tls', 'test');
INSERT INTO account (organization, actor, owner, id, display_name, email, provider, imap_host, imap_port, imap_security, smtp_host, smtp_port, smtp_security, username)
    VALUES (:'org', '00000000-0000-0000-0000-000000000000', 'organization', :'mailbox', 'Support', 'support@example.test', 'custom', 'imap.example.test', 993, 'tls', 'smtp.example.test', 465, 'tls', 'support');
INSERT INTO mail_route (organization, id, account_id, provider, interface_major, destination) VALUES (:'org', :'route', :'mailbox', 'org.example.receiver', 1, 'queue');
INSERT INTO routed_message (organization, id, route_id, size, raw) VALUES (:'org', :'routed', :'route', 4, 'text');
INSERT INTO route_delivery (organization, id, route_id, route_revision, message, provider, interface_major, destination, grant_id, attachments, status)
    VALUES (:'org', :'delivery', :'route', 1, :'routed', 'org.example.receiver', 1, 'queue', 'a0000000-0000-4000-8000-000000000001', true, 'discarded');
INSERT INTO route_delivery (organization, id, route_id, route_revision, message, provider, interface_major, destination, grant_id, attachments, status, replaces)
    VALUES (:'org', gen_random_uuid(), :'route', 1, :'routed', 'org.example.receiver', 1, 'queue', 'a0000000-0000-4000-8000-000000000001', true, 'accepted', :'delivery');
INSERT INTO folder (account_id, id, name, display_name) VALUES (:'account', :'folder', 'INBOX', 'Inbox');
INSERT INTO message (account_id, folder_id, id, uidvalidity, uid, thread_key, sent_at) VALUES (:'account', :'folder', :'message', 1, 1, 'thread', now());
INSERT INTO message_body (message_id, raw) VALUES (:'message', 'body');
INSERT INTO draft (organization, actor, id, account_id, message_id) VALUES (:'org', :'actor', :'draft', :'account', 'draft@example.test');
INSERT INTO draft_attachment (draft_id, id, filename, content_type, size) VALUES (:'draft', gen_random_uuid(), 'a.txt', 'text/plain', 0);
INSERT INTO submission (organization, actor, id, account_id, message_id, subject, envelope_from, envelope_to, status)
    VALUES (:'org', :'actor', :'submission', :'account', 'sent@example.test', 'Sent', 'test@example.test', '{other@example.test}', 'relayed');
INSERT INTO submission (organization, actor, id, account_id, message_id, subject, envelope_from, envelope_to, status, application, grant_id)
    VALUES (:'org', '00000000-0000-0000-0000-000000000000', :'delivery', :'mailbox', 'application@example.test', 'Sent', 'support@example.test', '{other@example.test}', 'relayed', 'org.example.receiver', 'a0000000-0000-4000-8000-000000000001');
INSERT INTO application_message (organization, application, operation_id, account_id, submission_id, request_digest, recipients)
    VALUES (:'org', 'org.example.receiver', gen_random_uuid(), :'mailbox', :'delivery', decode(repeat('00', 32), 'hex'), 1);
INSERT INTO application_attachment (organization, application, attachment_id, account_id, id, size) VALUES (:'org', 'org.example.receiver', gen_random_uuid(), :'mailbox', gen_random_uuid(), 1);
INSERT INTO content_part (submission_id, place, data) VALUES (:'submission', 0, 'part');
INSERT INTO rule_set (account_id) VALUES (:'account');
INSERT INTO account_grant (account_id, actor, access) VALUES (:'account', gen_random_uuid(), 'read');
INSERT INTO account_group_grant (account_id, group_id, access) VALUES (:'account', 'group', 'read');
INSERT INTO account_invitation (account_id, code_hash, access, expires_at) VALUES (:'account', :'org', 'read', now());
INSERT INTO scheduling_operation (organization, actor, operation_id, account_id, submission_id, method, request_digest)
    VALUES (:'org', :'actor', gen_random_uuid(), :'account', :'submission', 'REQUEST', decode(repeat('00', 32), 'hex'));
INSERT INTO scheduling_reply (position, account_id, source, component, organizer, uid, sequence, dtstamp, attendee, partstat)
    VALUES (:n, :'account', 'source', 0, 'a@example.test', 'uid', 0, '20260101T000000Z', 'b@example.test', 'ACCEPTED');
INSERT INTO preference (organization, actor, value) VALUES (:'org', :'actor', '{}');
INSERT INTO personal_setting (organization, actor) VALUES (:'org', :'actor');
INSERT INTO personal_blocked_sender (organization, actor, position, entry) VALUES (:'org', :'actor', 0, 'x@example.test');
INSERT INTO setting_request (organization, actor, route, request_id, digest, response) VALUES (:'org', :'actor', 'route', gen_random_uuid(), 'digest', '{}');
INSERT INTO setting_request (organization, actor, route, request_id, digest, response) VALUES ('', :'actor', 'server', gen_random_uuid(), 'digest', '{}');
INSERT INTO level_setting (level, organization) VALUES ('organization', :'org');
INSERT INTO level_entry (level, organization, list, position, entry) VALUES ('organization', :'org', 'blocked', 0, 'x@example.test');
INSERT INTO actor_access (organization, actor, authorized_at) VALUES (:'org', :'actor', now());
INSERT INTO mail_audit (organization, actor, action, outcome) VALUES (:'org', :'actor', 'test', 'success');
COMMIT;
SQL
    } | as fp_mail_m
}
# Every row of Mail's tables, in a fixed order. Counters and pg_dump's random marks are left out.
rows() { docker exec "$name" pg_dump -U fp_mail_m -d fp_mail --data-only --inserts --schema=public | grep '^INSERT' | LC_ALL=C sort; }
grant() { as fp_mail_m <<<"INSERT INTO fp_retained.mail_purge_grant (plan_hash, organization, scope_id) VALUES ('$1', '$2', '$3')"; }
purge() { as fp_mail_purge <<<"SELECT fp_retained.purge('$1', '$2', '${4:-org.fuzzypeanut.mail}', '$3')" 2>&1; }
# refused TEXT COMMAND...: the command fails with the text and no row has changed.
refused() {
    local text=$1 said; shift
    rows >"$work/before"
    if said=$("$@"); then fail "not refused: $text"; fi
    [[ $said == *"$text"* ]] || fail "expected '$text', got: $said"
    rows | cmp -s - "$work/before" || fail "rows changed although it was refused: $text"
}
# The function of a newer file goes over an installed one, and the maintenance login keeps its right to call it.
sed -n '/^CREATE OR REPLACE FUNCTION/,/^\$\$;/p' maintenance/purge.sql >"$work/function.sql"
as fp_mail_m <"$work/function.sql"
first=$(printf 'a%.0s' {1..43}) second=$(printf 'b%.0s' {1..43})

fill org-second 2
as fp_mail_m <<<"INSERT INTO hosting_organization (organization) VALUES ('org-second')"
rows >"$work/second"
fill org-first 1
rows >"$work/both"
# The rows of the first organization reach every table that is purged, or the test would prove nothing about it.
lists=$(sed -n '/by_organization CONSTANT/,/hosting CONSTANT/p' maintenance/purge.sql | sed '$d' | grep -o "'[a-z_]*'" | tr -d "'")
[[ $(wc -l <<<"$lists") -eq 27 ]] || fail "purge.sql lists $(wc -l <<<"$lists") tables to purge; fill the new ones here"
for table in $lists; do
    [[ $(grep -c "^INSERT INTO public.$table " "$work/both") -gt $(grep -c "^INSERT INTO public.$table " "$work/second" || true) ]] \
        || fail "the test puts no row of the first organization into $table"
done

refused 'owner authorization denied' purge "$first" org-first scope-first
grant "$first" org-first scope-first
refused 'owner authorization denied' purge "$first" org-second scope-second
refused 'purge application denied' purge "$first" org-first scope-first org.fuzzypeanut.contacts
as fp_mail_m <<<"UPDATE fp_retained.mail_scope SET held = true WHERE organization = 'org-first'"
refused 'scope held' purge "$first" org-first scope-first
as fp_mail_m <<<"UPDATE fp_retained.mail_scope SET held = false"
as fp_mail_m <<<'CREATE TABLE added_later (id bigint)'
refused 'does not know these tables: added_later' purge "$first" org-first scope-first
as fp_mail_m <<<'DROP TABLE added_later'
grant "$second" org-second scope-second
refused 'has hosted mail' purge "$second" org-second scope-second
# The server's own journal names an organization in a column with another name.
as fp_mail_m <<'SQL'
INSERT INTO hosting_server_revision (revision, state, content_hash, operation)
    VALUES (1, 'target', decode(repeat('00', 32), 'hex'), 'hosting.sensitivity.set');
INSERT INTO hosting_server_intent (id, revision, operation, actor, administrator)
    VALUES (gen_random_uuid(), 1, 'hosting.sensitivity.set', gen_random_uuid(), 'org-first');
SQL
refused 'names the organization: hosting_server_intent' purge "$first" org-first scope-first
as fp_mail_m <<<'DELETE FROM hosting_server_intent; DELETE FROM hosting_server_revision'
# A part whose submission is gone could belong to anyone.
as fp_mail_m <<<"INSERT INTO content_part VALUES ('00000000-0000-4000-8009-000000000001', 0, 'part')"
refused 'complete scope: content_part' purge "$first" org-first scope-first
as fp_mail_m <<<"DELETE FROM content_part WHERE submission_id = '00000000-0000-4000-8009-000000000001'"
# A transaction that is writing: the purge does not wait for it.
docker exec "$name" psql -X -q -U fp_mail_m -d fp_mail -c "BEGIN; UPDATE account SET display_name = display_name; SELECT pg_sleep(600)" >/dev/null 2>&1 &
for _ in $(seq 60); do [[ $(as postgres <<<"SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'") == 1 ]] && break; sleep 1; done
refused 'could not obtain lock on relation "public.account"' purge "$first" org-first scope-first
[[ $(as postgres <<<"SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE wait_event = 'PgSleep'") == 1 ]] || fail 'the writing transaction was gone'
wait
runtime() { as fp_mail_r <<<"SELECT fp_retained.purge('$first', 'org-first', 'org.fuzzypeanut.mail', 'scope-first')" 2>&1; }
refused 'permission denied for schema fp_retained' runtime
direct() { as fp_mail_purge <<<'SELECT count(*) FROM mail_audit' 2>&1; }
refused 'permission denied' direct

[[ $(purge "$first" org-first scope-first) == "fp.retained-purge.v1/deleted/$first" ]] || fail 'the purge gave no receipt'
rows >"$work/after"
diff "$work/second" "$work/after" >&2 || fail 'the rows after the purge are not exactly those of the other organization and the server'
# The same plan again gives the same receipt and leaves alone what a later installation has stored.
fill org-first 1
rows >"$work/both"
[[ $(purge "$first" org-first scope-first) == "fp.retained-purge.v1/deleted/$first" ]] || fail 'the receipt could not be had again'
rows | cmp -s - "$work/both" || fail 'an old plan deleted rows of a later installation'
echo "PASS a purge deletes every row of one organization from $(wc -l <<<"$lists") tables and no other row, and refuses hosted mail, a held scope, a missing authorization, a writing transaction and a table it does not know"
