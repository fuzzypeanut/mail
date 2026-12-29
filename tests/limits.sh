# Sourced by tests/run.sh, after its setup phase: one member, or one mail server, cannot take what the others need.
# FP_TEST_SUITE=limits runs these checks alone.
limits() {
    docker run --rm --network "$network" --user 999:999 -v "$root/client:/fixture" -v "$root/mailserver:/mailserver:ro" \
        -v "$tests:/tests:ro" -e FP_PROJECT="$project" -e FP_TEST_PROVIDER="$provider" "$python" python -B /tests/limits.py "$@" || { on_failure; exit 1; }
}

# A request that holds a database connection and waits for a second one stops everybody, once there are as many of them as
# connections. Here they all wait for the same table until most of the connections are taken, and then go on together.
limits crowd_prepare
for request in saves sends; do
    as_owner >/dev/null <<'SQL' &
BEGIN;
LOCK TABLE draft IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    FOR i IN 1..100 LOOP
        PERFORM pg_sleep(0.2);
        EXIT WHEN (SELECT count(*) FROM pg_locks WHERE NOT granted AND relation='draft'::regclass) >= 12;
    END LOOP;
    PERFORM pg_sleep(1);
    IF (SELECT count(*) FROM pg_locks WHERE NOT granted AND relation='draft'::regclass) < 12 THEN RAISE EXCEPTION 'the requests did not come together'; END IF;
END $$;
COMMIT;
SQL
    holder=$!
    sleep 1
    limits "crowd_$request"
    wait "$holder" || { echo 'FAIL the requests did not wait for the table together'; exit 1; }
done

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
while ((SECONDS - begun < 45)); do [ "$(neighbour 'm.snoozed_until IS NULL AND NOT m.seen')" != t ] || break; sleep .5; done
expect "the return of another member's snoozed message within 45 seconds" "$(neighbour 'm.snoozed_until IS NULL AND NOT m.seen')" t
echo "PASS 250 snoozed messages that can not be returned do not hold up another member's: it returned after $((SECONDS - begun)) s"
limits share_remove
