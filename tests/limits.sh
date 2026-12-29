# Sourced by tests/run.sh, after its setup phase: one member, or one mail server, cannot take what the others need.
# FP_TEST_SUITE=limits runs these checks alone.
limits() {
    docker run --rm --network "$network" --user 999:999 -v "$root/client:/fixture" -v "$root/mailserver:/mailserver:ro" \
        -v "$tests:/tests:ro" -e FP_PROJECT="$project" -e FP_TEST_PROVIDER="$provider" "$python" python -B /tests/limits.py "$@" || { on_failure; exit 1; }
}

# A request that holds a database connection and waits for a second one stops everybody, once there are as many of them as
# connections. Here they all wait for the same table until most of the connections are taken, and then go on together.
# together COUNT: that many of them.
together() { as_owner >/dev/null <<SQL
BEGIN;
LOCK TABLE draft IN ACCESS EXCLUSIVE MODE;
DO \$\$ BEGIN
    FOR i IN 1..600 LOOP
        PERFORM pg_sleep(0.2);
        EXIT WHEN (SELECT count(*) FROM pg_locks WHERE NOT granted AND relation='draft'::regclass) >= $1;
    END LOOP;
    PERFORM pg_sleep(1);
    IF (SELECT count(*) FROM pg_locks WHERE NOT granted AND relation='draft'::regclass) < $1 THEN RAISE EXCEPTION 'the requests did not come together'; END IF;
END \$\$;
COMMIT;
SQL
}
# The table is locked before the first request, however long that takes.
drafts_locked() {
    for _ in $(seq 1 120); do
        [ "$(echo "SELECT count(*) FROM pg_locks WHERE granted AND mode='AccessExclusiveLock' AND relation='draft'::regclass" | as_owner)" != 1 ] || return 0
        sleep .5
    done
    echo 'FAIL the table was not locked'; exit 1
}
limits crowd_prepare
for request in saves sends; do
    together 12 &
    holder=$!
    drafts_locked
    limits "crowd_$request"
    wait "$holder" || { echo 'FAIL the requests did not wait for the table together'; exit 1; }
done

# Requests that are given up while their statements wait, and statements that then fail: every connection is of use again.
as_owner >/dev/null <<'SQL' &
BEGIN;
LOCK TABLE draft IN ACCESS EXCLUSIVE MODE;
DO $$ DECLARE most int := 0; now_waiting int; BEGIN
    FOR i IN 1..1200 LOOP
        PERFORM pg_sleep(0.1);
        SELECT count(*) INTO now_waiting FROM pg_locks WHERE NOT granted AND relation='draft'::regclass;
        most := greatest(most, now_waiting);
        EXIT WHEN most >= 12 AND now_waiting = 0;
    END LOOP;
    IF most < 12 OR now_waiting > 0 THEN RAISE EXCEPTION '% requests waited together, % still do', most, now_waiting; END IF;
END $$;
COMMIT;
SQL
holder=$!
drafts_locked
limits crowd_gives_up
# The table stays locked until none waits any more: whatever still does is ended here, the others by Mail's own limit.
echo "SELECT count(*) FILTER (WHERE pg_cancel_backend(pid)) FROM pg_locks WHERE NOT granted AND relation='draft'::regclass" | as_runtime >/dev/null
wait "$holder" || { echo 'FAIL the requests did not wait for the table together'; exit 1; }
# All 16 of the pool: whatever a worker uses meanwhile is back at once, and the next request takes it.
together 16 &
holder=$!
drafts_locked
limits crowd_returns
wait "$holder" || { echo 'FAIL the 16 connections did not all come back from requests that were given up'; on_failure; exit 1; }
echo 'PASS all 16 connections work at the same time again after requests that were given up and whose statements then failed'

# One member has six mailboxes on a server that hangs, all due for a day, and 250 snoozed messages there that have been due
# for as long. Another member's mailbox on another server is synchronized, and their snoozed message returns, all the same.
limits share_prepare
as_owner >/dev/null <<'SQL'
UPDATE account SET next_sync_at=clock_timestamp() - interval '1 day' WHERE email LIKE 'limits-hanging%';
INSERT INTO message SELECT (jsonb_populate_record(m, jsonb_build_object('id', gen_random_uuid(), 'account_id', f.account_id, 'folder_id', f.id,
    'uid', 1000 + n, 'uidvalidity', coalesce(f.uidvalidity, 1), 'snoozed_until', clock_timestamp() - interval '1 day'))).*
    FROM message m JOIN account a ON a.id=m.account_id, generate_series(1, 250) n,
        (SELECT f.* FROM folder f JOIN account h ON h.id=f.account_id WHERE h.email='limits-hanging0@example.test' AND f.role='inbox') f
    WHERE a.email='limits-neighbour@example.test' AND m.subject='Limits snoozed';
SQL
count_hanging() { echo "SELECT count(*) FROM account WHERE email LIKE 'limits-hanging%' AND sync_claim IS NOT NULL" | as_owner; }
for _ in $(seq 1 100); do [ "$(count_hanging)" -lt 2 ] || break; sleep .2; done
[ "$(count_hanging)" -ge 2 ] || { echo 'FAIL the hanging mailboxes are not being synchronized, so this shows nothing'; on_failure; exit 1; }
sleep 6
begun=$SECONDS
as_owner >/dev/null <<'SQL'
UPDATE account SET sync_requested=true, last_sync_at=NULL WHERE email='limits-neighbour@example.test';
UPDATE message SET seen=true, snoozed_until=clock_timestamp() WHERE subject='Limits snoozed' AND account_id=(SELECT id FROM account WHERE email='limits-neighbour@example.test');
SQL
neighbour() { echo "SELECT $1 FROM account a JOIN message m ON m.account_id=a.id WHERE a.email='limits-neighbour@example.test' AND m.subject='Limits snoozed'" | as_owner; }
for _ in $(seq 1 75); do [ "$(neighbour 'a.last_sync_at IS NOT NULL')" != t ] || break; sleep .2; done
expect "the synchronization of another member's mailbox within 15 seconds, beside six that hang" "$(neighbour 'a.last_sync_at IS NOT NULL')" t
[ "$(count_hanging)" -le 2 ] || { echo "FAIL $(count_hanging) mailboxes of one member are synchronized at a time"; on_failure; exit 1; }
echo "PASS six mailboxes on a server that hangs take two places at most: another member's was synchronized after $((SECONDS - begun)) s"
while ((SECONDS - begun < 30)); do [ "$(neighbour 'm.snoozed_until IS NULL AND NOT m.seen')" != t ] || break; sleep .5; done
expect "the return of another member's snoozed message within 30 seconds" "$(neighbour 'm.snoozed_until IS NULL AND NOT m.seen')" t
echo "PASS 250 snoozed messages that can not be returned do not hold up another member's: it returned after $((SECONDS - begun)) s"
# Thirty sent messages in those mailboxes have waited for a day for the search for their Sent copy, one of the other member
# for a minute.
as_owner >/dev/null <<'SQL'
INSERT INTO submission (organization, actor, id, account_id, message_id, subject, envelope_from, envelope_to, status, sent_copy, reconcile_next)
    SELECT organization, actor, gen_random_uuid(), id, gen_random_uuid()::text || '@example.test', 'Limits copy', email, '{bob@example.test}', 'relayed', 'pending', clock_timestamp() - interval '1 day'
    FROM account, generate_series(1, 5) WHERE email LIKE 'limits-hanging%';
SQL
copies() { echo "SELECT $1 FROM submission s JOIN account a ON a.id=s.account_id WHERE s.subject='Limits copy' AND a.email LIKE 'limits-$2%'" | as_owner; }
for _ in $(seq 1 100); do [ "$(copies 'count(s.claim)' hanging)" = 0 ] || break; sleep .2; done
[ "$(copies 'count(s.claim)' hanging)" -ge 1 ] || { echo 'FAIL no Sent copy is looked for on the hanging server, so this shows nothing'; on_failure; exit 1; }
begun=$SECONDS
as_owner >/dev/null <<'SQL'
INSERT INTO submission (organization, actor, id, account_id, message_id, subject, envelope_from, envelope_to, status, sent_copy, reconcile_next)
    SELECT organization, actor, gen_random_uuid(), id, gen_random_uuid()::text || '@example.test', 'Limits copy', email, '{bob@example.test}', 'relayed', 'pending', clock_timestamp() - interval '1 minute'
    FROM account WHERE email='limits-neighbour@example.test';
SQL
for _ in $(seq 1 75); do [ "$(copies 's.reconcile_next > s.created_at' neighbour)" != t ] || break; sleep .2; done
expect "the search for another member's Sent copy within 15 seconds, beside thirty on a server that hangs" "$(copies 's.reconcile_next > s.created_at' neighbour)" t
[ "$(copies 'count(s.claim)' hanging)" -le 2 ] || { echo "FAIL $(copies 'count(s.claim)' hanging) Sent copies of one member are looked for at a time"; on_failure; exit 1; }
echo "PASS thirty searches for Sent copies on a server that hangs do not hold up another member's: it was made after $((SECONDS - begun)) s"
for _ in $(seq 1 180); do [ "$(copies 'count(*) FILTER (WHERE s.reconcile_failures > 0)' hanging)" = 0 ] || break; sleep .5; done
sleep 1
expect 'the messages of a mailbox that wait after one failed connection' "$(as_owner <<'SQL'
SELECT string_agg(DISTINCT waiting::text, ' ') FROM (SELECT count(*) FILTER (WHERE reconcile_failures=1 AND reconcile_next > clock_timestamp()) AS waiting
    FROM submission WHERE subject='Limits copy' GROUP BY account_id HAVING max(reconcile_failures) > 0) mailbox;
SQL
)" 5
echo 'PASS after one failed connection the other searches of the mailbox wait as well'
# 4,000 messages are too old to be kept, and removing one takes a tenth of a second here: together more than any time limit.
# What is removed stays removed, and mailboxes are synchronized meanwhile.
as_owner >/dev/null <<'SQL'
INSERT INTO message SELECT (jsonb_populate_record(m, jsonb_build_object('id', gen_random_uuid(), 'account_id', f.account_id, 'folder_id', f.id,
    'uid', 5000 + n, 'uidvalidity', coalesce(f.uidvalidity, 1), 'snoozed_until', NULL, 'body_state', 'cached', 'subject', 'Limits old', 'sent_at', '2020-01-01'))).*
    FROM message m JOIN account a ON a.id=m.account_id, generate_series(1, 4000) n,
        (SELECT f.* FROM folder f JOIN account h ON h.id=f.account_id WHERE h.email='limits-hanging0@example.test' AND f.role='inbox') f
    WHERE a.email='limits-neighbour@example.test' AND m.subject='Limits snoozed';
INSERT INTO message_body (message_id, raw) SELECT id, 'x' FROM message WHERE subject='Limits old';
CREATE FUNCTION limits_removal() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(0.1); RETURN OLD; END';
CREATE TRIGGER limits_removal BEFORE DELETE ON message_body FOR EACH ROW EXECUTE FUNCTION limits_removal();
UPDATE account SET retention_days=30 WHERE email='limits-hanging0@example.test';
SQL
old() { echo "SELECT count(*) FROM message JOIN message_body b ON b.message_id=id WHERE subject='Limits old'" | as_owner; }
for _ in $(seq 1 90); do [ "$(old)" = 4000 ] || break; sleep 1; done
left=$(old)
[ "$left" -lt 4000 ] && [ "$left" -gt 1000 ] || { echo "FAIL of 4,000 messages that are too old, $left still have their content after a part of the time that all take"; on_failure; exit 1; }
begun=$SECONDS
echo "UPDATE account SET sync_requested=true, last_sync_at=NULL WHERE email='limits-neighbour@example.test'" | as_owner >/dev/null
for _ in $(seq 1 75); do [ "$(neighbour 'a.last_sync_at IS NOT NULL')" != t ] || break; sleep .2; done
expect "a synchronization within 15 seconds while old mail is removed" "$(neighbour 'a.last_sync_at IS NOT NULL')" t
synchronized=$((SECONDS - begun))
for _ in $(seq 1 30); do [ "$(old)" -ge "$left" ] || break; sleep 1; done
[ "$(old)" -lt "$left" ] && [ "$(old)" -gt 0 ] || { echo "FAIL the removal of old mail did not go on: $left, then $(old)"; on_failure; exit 1; }
echo "PASS old mail is removed in parts that stay done, and another member's mailbox was synchronized after $synchronized s meanwhile"
# One of them can't be removed. All the others are.
as_owner >/dev/null <<'SQL'
UPDATE message SET subject='Limits stays' WHERE id=(SELECT id FROM message JOIN message_body b ON b.message_id=id WHERE subject='Limits old' ORDER BY id LIMIT 1);
CREATE OR REPLACE FUNCTION limits_removal() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN
    IF EXISTS (SELECT FROM message WHERE id=OLD.message_id AND subject=''Limits stays'') THEN RAISE EXCEPTION ''not this one''; END IF; RETURN OLD; END';
SQL
for _ in $(seq 1 120); do [ "$(old)" != 0 ] || break; sleep 1; done
expect 'the old messages beside one that can not be removed' "$(old)" 0
expect 'the state of the messages that were removed' "$(echo "SELECT string_agg(DISTINCT body_state, ' ') FROM message WHERE subject='Limits old'" | as_owner)" expired
expect 'the message that can not be removed' "$(echo "SELECT count(*) FROM message JOIN message_body b ON b.message_id=id WHERE subject='Limits stays' AND body_state='cached'" | as_owner)" 1
echo 'PASS a message that can not be removed does not keep the others'
echo 'DROP TRIGGER limits_removal ON message_body; DROP FUNCTION limits_removal()' | as_owner >/dev/null
limits share_remove

# What one member stores. The rows are put in directly, as an earlier version could have left them. Alice may have drafts
# and messages from the checks before: only what is missing to the limit is added.
fill() { as_owner >/dev/null; }
fill <<'SQL'
INSERT INTO draft (organization, actor, id, account_id, message_id, subject)
    SELECT a.organization, a.actor, gen_random_uuid(), a.id, gen_random_uuid()::text || '@example.test', 'Filled' FROM account a,
        generate_series(1, 1000 - (SELECT count(*) FROM draft d WHERE d.organization=a.organization AND d.actor=a.actor)) WHERE a.email='alice@example.test';
SQL
limits filled_drafts
echo "DELETE FROM draft WHERE subject='Filled'" | fill
limits filled_attachments
fill <<'SQL'
INSERT INTO draft (organization, actor, id, account_id, message_id, subject)
    SELECT organization, actor, gen_random_uuid(), id, gen_random_uuid()::text || '@example.test', 'Filled' FROM account, generate_series(1, 164) WHERE email='alice@example.test';
INSERT INTO draft_attachment (draft_id, id, filename, content_type, size) SELECT id, gen_random_uuid(), 'filled.bin', 'application/octet-stream', 25 * 1024 * 1024 FROM draft WHERE subject='Filled';
SQL
limits filled_bytes
fill <<'SQL'
DELETE FROM draft WHERE subject='Filled';
INSERT INTO submission (organization, actor, id, account_id, message_id, subject, envelope_from, envelope_to, raw, status, not_before)
    SELECT a.organization, a.actor, gen_random_uuid(), a.id, gen_random_uuid()::text || '@example.test', 'Filled', a.email, '{bob@example.test}', 'x', 'scheduled', clock_timestamp() + interval '30 days'
    FROM account a, generate_series(1, 2000 - (SELECT count(*) FROM submission s WHERE s.organization=a.organization AND s.actor=a.actor AND s.raw IS NOT NULL)) WHERE a.email='alice@example.test';
SQL
limits filled_waiting
# Records that nothing needs any more go after 90 days; the others stay, and one that failed loses its content only.
fill <<'SQL'
UPDATE submission SET subject='Filled '||n, raw='x', updated_at=clock_timestamp() - CASE n WHEN 5 THEN interval '89 days' ELSE interval '91 days' END,
    status=CASE n WHEN 2 THEN 'cancelled' WHEN 4 THEN 'failed' WHEN 6 THEN 'scheduled' ELSE 'relayed' END, sent_copy=CASE n WHEN 3 THEN 'pending' ELSE 'reconciled' END,
    reconcile_next=clock_timestamp() + interval '1 day'
    FROM (SELECT id AS picked, row_number() OVER () AS n FROM submission WHERE subject='Filled' AND status='scheduled' LIMIT 6) p WHERE id=picked;
DELETE FROM submission WHERE subject='Filled';
SQL
kept() { echo "SELECT string_agg(substr(subject, 8)||CASE WHEN raw IS NULL THEN '-' ELSE '+' END, ' ' ORDER BY subject) FROM submission WHERE subject LIKE 'Filled %'" | as_owner; }
for _ in $(seq 1 50); do [ "$(kept)" != '3+ 4- 5+ 6+' ] || break; sleep 1; done
expect 'the records of messages after 90 days' "$(kept)" '3+ 4- 5+ 6+'
echo "DELETE FROM submission WHERE subject LIKE 'Filled %'" | fill
echo 'PASS records of sent and cancelled messages go after 90 days; a message that waits, or whose Sent copy is still looked for, stays'
# 50 KB for downloaded mail, and six messages of 20 KB each. The size that the test server reports leaves out the header.
docker rm -f "$project-mail" >/dev/null
start_mail mail -e FP_MAIL_TEST_CACHE_BYTES=50000
run_phase answering
limits cache_prepare
cache() { echo "SELECT string_agg(substr(m.subject, 7)||' '||m.body_state, ', ' ORDER BY m.subject) FROM message m JOIN account a ON a.id=m.account_id WHERE a.email='limits-cache@example.test'" | as_owner; }
total() { echo "SELECT sum(octet_length(b.raw)) <= 60000 FROM message_body b JOIN message m ON m.id=b.message_id JOIN account a ON a.id=m.account_id JOIN account mine ON mine.organization=a.organization AND mine.actor=a.actor WHERE mine.email='limits-cache@example.test'" | as_owner; }
for _ in $(seq 1 60); do [ "$(cache)" = "${cache_now:-}" ] && [[ "$(cache)" != *pending* ]] && break; cache_now=$(cache); sleep 1; done
expect 'the downloaded mail of a member within the limit' "$(total)" t
[[ "$(cache)" == *'0 expired'* && "$(cache)" != *pending* ]] || { echo "FAIL the content of older messages beyond the limit: $(cache)"; on_failure; exit 1; }
limits cache_check
docker rm -f "$project-mail" >/dev/null
start_mail
run_phase answering
