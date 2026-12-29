# Sourced by tests/run.sh, after its setup phase: rules and blocked senders leave alone what was in the Inbox before Mail,
# however many passes its first synchronization takes. FP_TEST_SUITE=first runs these checks alone.
first() {
    docker run --rm --network "$network" --user 999:999 -v "$root/client:/fixture" -v "$root/mailserver:/mailserver:ro" \
        -v "$tests:/tests:ro" -e FP_PROJECT="$project" -e FP_TEST_PROVIDER="$provider" "$python" python -B /tests/first_sync.py "$@" || { on_failure; exit 1; }
}
box() { echo "SELECT $1 FROM folder f JOIN account a ON a.id=f.account_id WHERE a.email='first-sync@example.test' AND f.role='inbox'" | as_owner; }
# until WHAT SECONDS CONDITION on the Inbox f and its account a
until_box() {
    for _ in $(seq 1 $(($2 * 5))); do [ "$(box "$3")" != t ] || return 0; sleep .2; done
    echo "FAIL $1 did not come"; on_failure; exit 1
}
# What is stored under the newest UIDVALIDITY.
stored='(SELECT count(*) FROM message m WHERE m.folder_id=f.id AND m.uidvalidity=(SELECT max(uidvalidity) FROM message n WHERE n.folder_id=f.id))'
pause() { echo "UPDATE first_sync_pause SET seconds=$1" | as_owner >/dev/null; }
sync_first() { echo "UPDATE account SET sync_requested=true WHERE email='first-sync@example.test'" | as_owner >/dev/null; }
# The server has renumbered the Inbox since the last synchronization, which had taken in everything.
renumber() {
    until_box 'the end of the synchronization' 180 "a.sync_claim IS NULL AND NOT a.sync_continues AND NOT EXISTS (SELECT FROM message m WHERE m.folder_id=f.id AND (NOT m.rules_applied OR m.body_state='pending'))"
    as_owner >/dev/null <<'SQL'
BEGIN;
UPDATE message SET uidvalidity=uidvalidity - 1 WHERE folder_id=(SELECT f.id FROM folder f JOIN account a ON a.id=f.account_id WHERE a.email='first-sync@example.test' AND f.role='inbox');
UPDATE folder SET uidvalidity=uidvalidity - 1, old_uidvalidity=old_uidvalidity - 1 WHERE account_id=(SELECT id FROM account WHERE email='first-sync@example.test') AND role='inbox';
COMMIT;
SQL
    before=$(box f.uidvalidity)
}
# Every batch of 250 headers takes as long as the table says.
as_owner >/dev/null <<SQL
CREATE TABLE first_sync_pause (seconds float8 NOT NULL);
INSERT INTO first_sync_pause VALUES (24);
CREATE FUNCTION first_sync_pause() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public AS 'BEGIN PERFORM pg_sleep(seconds) FROM first_sync_pause; RETURN NEW; END';
CREATE TRIGGER first_sync_pause BEFORE INSERT ON message FOR EACH ROW WHEN (NEW.subject ~ '^First sync [0-9]*(000|250|500|750)$') EXECUTE FUNCTION first_sync_pause();
-- What the member's list was before is put back at the end.
CREATE TABLE first_sync_before AS SELECT * FROM personal_setting WHERE organization='org-first' AND actor='46de3c9a-04d8-41ce-a54e-dde67e4dcbac';
INSERT INTO personal_setting (organization, actor, blocked_senders_set) VALUES ('org-first', '46de3c9a-04d8-41ce-a54e-dde67e4dcbac', true)
    ON CONFLICT (organization, actor) DO UPDATE SET blocked_senders_set=true;
INSERT INTO personal_blocked_sender (organization, actor, position, entry) VALUES ('org-first', '46de3c9a-04d8-41ce-a54e-dde67e4dcbac', 1000, 'pest@blocked.test');
SQL

# A first pass that ends for its time.
first prepare
until_box 'the first header' 60 "$stored > 0"
first arrive
until_box 'the end of the first pass' 180 'f.uidvalidity IS NOT NULL'
[ "$(box "$stored BETWEEN 500 AND 4000")" = t ] || { echo "FAIL the first pass did not end for its time: it stored $(box "$stored")"; exit 1; }
pause 0
until_box 'the whole Inbox' 180 "$stored >= 5041"
first check
echo 'PASS rules and blocked senders leave old mail alone when the first synchronization ends for its time, and apply to mail that arrives meanwhile'

# The same after a new UIDVALIDITY, with more mail than a pass takes.
renumber
pause 1
sync_first
until_box 'the first header after the new UIDVALIDITY' 90 "f.uidvalidity=$before AND EXISTS (SELECT FROM message m WHERE m.folder_id=f.id AND m.uidvalidity > $before)"
first arrive
until_box 'the end of the first pass after the new UIDVALIDITY' 180 "f.uidvalidity > $before"
pause 0
until_box 'the whole Inbox after the new UIDVALIDITY' 180 "$stored >= 5042"
first check
echo 'PASS the same after the server has renumbered an Inbox of more messages than one pass takes'

# Mail is killed during the first pass, and mail arrives before it is back.
renumber
pause 2
sync_first
until_box 'the first header before the interruption' 90 "f.uidvalidity=$before AND EXISTS (SELECT FROM message m WHERE m.folder_id=f.id AND m.uidvalidity > $before)"
docker rm -f "$project-mail" >/dev/null
[ "$(box f.uidvalidity)" = "$before" ] || { echo 'FAIL the pass was over before Mail was killed'; exit 1; }
pause 0
first arrive
echo "UPDATE account SET sync_lease_until=clock_timestamp() WHERE email='first-sync@example.test' AND sync_claim IS NOT NULL" | as_owner >/dev/null
start_mail
run_phase answering
sync_first
until_box 'the whole Inbox after the interruption' 180 "f.uidvalidity > $before AND $stored >= 5043"
first check
echo 'PASS the same after a first pass that was interrupted'

# An earlier version left the Inbox half taken in, and nothing says which mail is old.
until_box 'the end of the synchronization' 180 'a.sync_claim IS NULL AND NOT a.sync_continues'
as_owner >/dev/null <<'SQL'
BEGIN;
DELETE FROM message WHERE folder_id=(SELECT f.id FROM folder f JOIN account a ON a.id=f.account_id WHERE a.email='first-sync@example.test' AND f.role='inbox') AND uid <= 1000;
UPDATE folder SET old_uidvalidity=NULL, old_uid=NULL WHERE account_id=(SELECT id FROM account WHERE email='first-sync@example.test');
COMMIT;
SQL
first arrive
sync_first
until_box 'the whole Inbox after an update' 180 "$stored >= 5044"
first check
echo 'PASS the same for an Inbox that an earlier version had taken in by half'

first remove
as_owner >/dev/null <<'SQL'
DROP TRIGGER first_sync_pause ON message;
DROP FUNCTION first_sync_pause();
DROP TABLE first_sync_pause;
DELETE FROM personal_blocked_sender WHERE entry='pest@blocked.test' AND position=1000;
UPDATE personal_setting s SET blocked_senders_set=b.blocked_senders_set FROM first_sync_before b WHERE s.organization=b.organization AND s.actor=b.actor;
DELETE FROM personal_setting WHERE organization='org-first' AND actor='46de3c9a-04d8-41ce-a54e-dde67e4dcbac' AND NOT EXISTS (SELECT FROM first_sync_before);
DROP TABLE first_sync_before;
SQL
