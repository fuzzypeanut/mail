# PRD 0098, sourced by run.sh: background work follows the member's current access to Mail. Two replicas share the database.
# Alice owns two mailboxes. One sends a message each second, the other is synchronized all the time. Each withdrawal is
# timed from its commit to the last message body that the relay received and the last synchronization that was stored.
sql() { as_owner <<<"$1"; }
# When the last policy was committed (its transaction began just before).
committed() { as_authority <<<"SELECT extract(epoch FROM max(occurred_at)) FROM policy_operator_journal WHERE organization_id='org-first'"; }
clock() { sql 'SELECT extract(epoch FROM clock_timestamp())'; }
policy_revision() { as_authority <<<"SELECT revision FROM organization_policy WHERE organization_id='org-first'"; }
access_policy() { run_authority install-policy mail-test org-first "$(policy_revision)" "/fixture/policy-access-$1" >/dev/null; }
member() { sql "SELECT $1 FROM actor_access WHERE organization='org-first' AND actor='$alice'"; }
mailbox() { sql "SELECT $1 FROM account WHERE email='access-sync@example.test'"; }
waiting() { sql "SELECT count(*) FROM submission WHERE subject LIKE '$1' AND status IN ('queued','scheduled') AND attempts=0 AND error_code IS NULL"; }
unfinished() { sql "SELECT count(*) FROM submission WHERE subject LIKE '$1' AND status<>'relayed'"; }
start_sending() { sql "UPDATE submission s SET not_before=clock_timestamp() + make_interval(secs => n)
    FROM (SELECT id, row_number() OVER (ORDER BY subject) AS n FROM submission WHERE subject LIKE '$1') x WHERE x.id=s.id"; }
# Access is withdrawn, and the five seconds in which Mail may still send on the platform's last answer are over.
withdrawn() { access_policy grant; sleep 5; }
# The minute between two questions about a denied member is over.
soon() { sql "UPDATE actor_access SET denied_at=denied_at - interval '1 minute', checked_at=checked_at - interval '1 minute' WHERE denied_at IS NOT NULL"; }
# keep_syncing SECONDS: ask for a synchronization twice a second.
keep_syncing() { local end=$((SECONDS + $1)); while ((SECONDS < end)); do sql "UPDATE account SET sync_requested=true WHERE email='access-sync@example.test' AND sync_claim IS NULL"; sleep .5; done; }
last_body() { fixture background_last | tail -1; }
since() { awk -v a="$1" -v b="$2" 'BEGIN {printf "%.1f", a-b}'; }
within() { awk -v a="$1" -v max="$2" 'BEGIN {exit !(a <= max)}' || { echo "FAIL $3: $1 s, at most $2 allowed"; on_failure; exit 1; }; }
until_relayed() {
    for _ in $(seq 1 "$2"); do [ "$(unfinished "$1")" != 0 ] || return 0; sleep 1; done
    echo "FAIL $1: $(unfinished "$1") messages were not sent"; on_failure; exit 1
}
change_access() { # withdraw|restore REASON
    if [ "$2" = account ]; then
        fixture "background_account_$1"
        docker restart -t 1 "$project-identity" >/dev/null
    elif [ "$1" = withdraw ]; then access_policy "$2"; else access_policy current; fi
}

run_phase background_policies
access_policy current
start_mail replica
run_phase background_setup
# Other suites on this database leave accounts of other members and organizations.
alice=$(sql "SELECT actor FROM account WHERE email='access-sync@example.test'")
for reason in grant member denied organization account; do
    run_phase background_sends "$reason"
    start_sending "Access $reason %"
    keep_syncing 5
    change_access withdraw "$reason"
    # The account counts as disabled from the end of the Identity that still named it.
    if [ "$reason" = account ]; then at=$(date -d "$(docker inspect -f '{{.State.FinishedAt}}' "$project-identity")" +%s.%N); else at=$(committed); fi
    keep_syncing 13
    sent=$(since "$(last_body)" "$at")
    synced=$(since "$(mailbox 'extract(epoch FROM last_sync_at)')" "$at")
    within "$sent" 5 "a message sent after withdrawing ($reason)"
    within "$synced" 5 "a synchronization after withdrawing ($reason)"
    left=$(waiting "Access $reason %")
    [ "$left" -ge 5 ] || { echo "FAIL $left messages wait after withdrawing ($reason)"; on_failure; exit 1; }
    expect "failed messages after withdrawing ($reason)" "$(sql "SELECT count(*) FROM submission WHERE subject LIKE 'Access $reason %' AND status='failed'")" 0
    expect "the denial after withdrawing ($reason)" "$(member 'denied_at IS NOT NULL')" t
    expect "the mailbox after withdrawing ($reason)" "$(mailbox "status IN ('pending','connected') AND status_code IS NULL AND sync_claim IS NULL")" t
    change_access restore "$reason"
    at=$(clock)
    # Once at its natural pace, then without the wait of up to a minute.
    if [ "$reason" != grant ]; then soon; fi
    until_relayed "Access $reason %" 180
    echo "MEASURED $reason: last message $sent s and last synchronization $synced s after the withdrawal; all $left waiting messages sent $(since "$(last_body)" "$at") s after its return"
    run_phase background_received "$reason"
done
# grep reads to the end: with -q it stops at the first match, docker logs fails, and pipefail turns a match into none.
docker logs "$project-mail" 2>&1 | grep 'mail background access: .* for 1 member' >/dev/null || { echo 'FAIL the log does not say that work is paused'; docker logs --tail 30 "$project-mail"; exit 1; }
! docker logs "$project-mail" 2>&1 | grep 'background access' | grep "$alice\|@" >/dev/null || { echo 'FAIL the log names a member'; exit 1; }
echo 'PASS every withdrawal stops sending and synchronization within 5 seconds on two replicas, loses no message, is logged without names, and ends when access returns'

# A slow SMTP server holds a delivery at its first recipient, and a slow IMAP server a synchronization, while access ends.
# The synchronization first: a server ends an SMTP connection that is held for too long, and then the attempt counts.
fixture background_stall
sql "UPDATE account SET sync_requested=true WHERE email='access-sync@example.test'"
for _ in $(seq 1 60); do [ "$(mailbox 'sync_claim IS NOT NULL')" != t ] || break; sleep .2; done
expect 'the held synchronization' "$(mailbox 'sync_claim IS NOT NULL')" t
run_phase background_held
withdrawn
run_phase authority_passed
sleep 10
run_phase background_not_sent
expect 'a delivery held while access ended' "$(sql "SELECT status, attempts, phase FROM submission WHERE subject='Access held'")" 'queued|0|none'
expect 'the pause before a delivery that was put back is tried again' "$(sql "SELECT put_back >= 1 AND not_before >= updated_at + interval '4 seconds' FROM submission WHERE subject='Access held'")" t
expect 'a synchronization held while access ended' "$(mailbox "sync_claim IS NULL AND status='connected'")" t
fixture background_resume
access_policy current
soon
until_relayed 'Access held' 60
run_phase background_received held
echo 'PASS access that ends while a slow SMTP or IMAP server is waited for stops the message before its body, and the synchronization, once the five seconds are over'

# The other way in which a held delivery ends: its connection is lost. Then the attempt counts, and the message waits as after
# any failed connection. Put back for want of an answer, it has 0 attempts (above).
run_phase background_cut
expect 'a delivery whose connection ended while it was held' "$(sql "SELECT status, attempts, phase, put_back, error_code FROM submission WHERE subject='Access cut'")" 'queued|1|none|0|RECIPIENT_REJECTED'
sql "UPDATE submission SET not_before=clock_timestamp() WHERE subject='Access cut'"
until_relayed 'Access cut' 60
run_phase background_received cut
echo 'PASS a delivery that loses its connection while it is held counts as an attempt and is sent once by the next one'

# The same for a synchronization while Authorization hangs: it ends with the last "yes", not with the open question. An account
# that is given back is due again at once, so next_sync_at says when that was.
for pause in .3 1.1 1.9; do
    fixture background_stall
    for _ in $(seq 1 100); do
        sql "UPDATE account SET sync_requested=true WHERE email='access-sync@example.test' AND sync_claim IS NULL"
        [ "$(mailbox 'sync_claim IS NOT NULL')" != t ] || break
        sleep .2
    done
    # One that began before the server stalled would end by itself.
    sleep 1
    expect "the held synchronization before the hang ($pause)" "$(mailbox 'sync_claim IS NOT NULL')" t
    sleep "$pause"
    docker pause "$project-authorization" >/dev/null
    at=$(clock)
    access_policy grant
    sleep 7
    expect "a synchronization while Authorization hangs ($pause)" "$(mailbox "sync_claim IS NULL AND status='connected' AND extract(epoch FROM next_sync_at) - $at BETWEEN 0 AND 4.7")" t
    echo "MEASURED hang after $pause s: the synchronization ended $(since "$(mailbox 'extract(epoch FROM next_sync_at)')" "$at") s after Authorization's last possible answer"
    access_policy current
    docker unpause "$project-authorization" >/dev/null
    fixture background_resume
    for _ in $(seq 1 60); do [ "$(mailbox "last_sync_at > to_timestamp($at)")" != t ] || break; sleep .5; done
    expect "the synchronization after the hang ($pause)" "$(mailbox "last_sync_at > to_timestamp($at)")" t
done
echo 'PASS a synchronization held by a slow IMAP server ends in time even when access ends while Authorization hangs'

for service in identity authorization; do
    run_phase background_sends "$service"
    docker pause "$project-$service" >/dev/null
    at=$(clock)
    start_sending "Access $service %"
    keep_syncing 20
    sent=$(since "$(last_body)" "$at")
    within "$sent" 5 "a message sent while $service does not answer"
    within "$(since "$(mailbox 'extract(epoch FROM last_sync_at)')" "$at")" 5 "a synchronization while $service does not answer"
    expect "a denial while $service does not answer" "$(member 'denied_at IS NULL')" t
    run_phase background_health
    docker unpause "$project-$service" >/dev/null
    at=$(clock)
    until_relayed "Access $service %" 180
    echo "MEASURED $service: all messages sent $(since "$(last_body)" "$at") s after it returned"
    run_phase background_received "$service"
done
echo 'PASS without an answer from Identity or Authorization nothing is sent or synchronized, and nobody is recorded as denied'

# 150 members without access whose mailboxes have been due for longer.
as_owner <<'SQL'
CREATE TEMP TABLE stranger AS SELECT gen_random_uuid() AS actor FROM generate_series(1,150);
INSERT INTO actor_access (organization, actor, authorized_at) SELECT 'org-first', actor, clock_timestamp() FROM stranger;
INSERT INTO account SELECT (jsonb_populate_record(a, jsonb_build_object('id', gen_random_uuid(), 'actor', s.actor,
    'email', 'stranger@example.test', 'next_sync_at', clock_timestamp() - interval '1 day', 'last_sync_at', NULL, 'status', 'connected',
    'sync_claim', NULL, 'sync_lease_until', NULL))).*
    FROM account a, stranger s WHERE a.email='access-sync@example.test';
SQL
at=$(clock)
keep_syncing 12
within "$(since "$(clock)" "$(mailbox 'extract(epoch FROM last_sync_at)')")" 6 'the last synchronization beside 150 members without access'
expect 'members without access' "$(sql "SELECT count(*), count(x.denied_at), count(a.last_sync_at) FROM account a JOIN actor_access x USING (organization, actor) WHERE a.email='stranger@example.test'")" '150|150|0'
sql "DELETE FROM actor_access x USING account a WHERE a.email='stranger@example.test' AND x.actor=a.actor; DELETE FROM account WHERE email='stranger@example.test'"
echo 'PASS more than 100 members without access are all denied and do not hold up the others'

# 320 members who may use Mail, all with older work: a synchronization that a member asks for comes first all the same, and a
# message for a healthy server leaves although the 320 wait for a server whose places are all taken.
run_phase background_crowd
docker restart -t 1 "$project-identity" >/dev/null
access_policy crowd
crowd=$(fixture background_crowd_ids | tail -1)
# The member's other mailboxes stay out of it: while two of them are synchronized, the requested one rightly waits.
others="FROM account WHERE (organization, actor) IN (SELECT organization, actor FROM account WHERE email='access-sync@example.test') AND email<>'access-sync@example.test'"
for _ in $(seq 1 300); do
    sql "UPDATE account SET sync_requested=false, sync_continues=false, next_sync_at=clock_timestamp() + interval '1 hour' WHERE id IN (SELECT id $others)"
    sql "UPDATE account SET next_sync_at=clock_timestamp() + interval '1 hour' WHERE email='access-sync@example.test'"
    [ "$(sql "SELECT count(*) $others AND sync_claim IS NOT NULL") $(mailbox 'sync_claim IS NULL AND NOT sync_requested')" != '0 t' ] || break
    sleep .2
done
expect "the member's other mailboxes that are being synchronized" "$(sql "SELECT count(*) $others AND sync_claim IS NOT NULL")" 0
as_owner >/dev/null <<SQL
BEGIN;
INSERT INTO actor_access (organization, actor, authorized_at) SELECT 'org-first', actor, clock_timestamp() FROM unnest('$crowd'::uuid[]) actor;
INSERT INTO account SELECT (jsonb_populate_record(a, jsonb_build_object('id', gen_random_uuid(), 'actor', c.actor, 'status', 'connected',
    'email', 'crowd@example.test', 'next_sync_at', clock_timestamp() - interval '1 day', 'last_sync_at', NULL, 'sync_requested', false,
    -- On the same server as the requested one, which would otherwise have a place of its own there.
    'imap_host', (SELECT imap_host FROM account WHERE email='access-sync@example.test'),
    'sync_claim', NULL, 'sync_lease_until', NULL))).*
    FROM account a, unnest('$crowd'::uuid[]) c(actor) WHERE a.email='access-send@example.test';
-- Whose turn came when. The end of a synchronization says nothing about that: those of the 320 fail at once.
CREATE TABLE access_turn (n bigserial, email text NOT NULL);
CREATE FUNCTION access_turn() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public AS 'BEGIN INSERT INTO access_turn (email) VALUES (NEW.email); RETURN NEW; END';
CREATE TRIGGER access_turn AFTER UPDATE ON account FOR EACH ROW WHEN (OLD.sync_claim IS NULL AND NEW.sync_claim IS NOT NULL) EXECUTE FUNCTION access_turn();
UPDATE account SET sync_requested=true, next_sync_at=clock_timestamp() + interval '1 hour', last_sync_at=NULL WHERE email='access-sync@example.test';
COMMIT;
SQL
for _ in $(seq 1 150); do [ "$(mailbox 'last_sync_at IS NOT NULL')" != t ] || break; sleep .2; done
expect 'the synchronization that a member asked for beside 320 allowed members' "$(mailbox 'last_sync_at IS NOT NULL')" t
expect 'the recorded turn of the requested synchronization' "$(sql "SELECT count(*)>0 FROM access_turn WHERE email='access-sync@example.test'")" t
earlier=$(sql "SELECT count(*) FROM access_turn WHERE email='crowd@example.test' AND n < (SELECT min(n) FROM access_turn WHERE email='access-sync@example.test')")
# A few can start with it at the same moment.
[ "$earlier" -le 20 ] || { echo "FAIL the synchronization that a member asked for began after $earlier others"; on_failure; exit 1; }
sql "UPDATE account SET next_sync_at=clock_timestamp() WHERE id IN (SELECT id $others)"
sql 'DROP TRIGGER access_turn ON account; DROP FUNCTION access_turn(); DROP TABLE access_turn' >/dev/null
# The platform needs longer for all of them than the four seconds for which an answer is valid. The member whom the SDK would
# name first, by the ID, has waited longest and has a turn all the same.
run_phase background_crowd_slow
docker restart -t 1 "$project-identity" >/dev/null
sql "UPDATE account SET status='connected', sync_requested=false, sync_claim=NULL, sync_lease_until=NULL, next_sync_at=clock_timestamp() - interval '2 days'
    - CASE WHEN actor::text=(SELECT min(actor::text) FROM account WHERE email='crowd@example.test') THEN interval '1 day' ELSE interval '0' END WHERE email='crowd@example.test'"
at=$(clock)
first() { sql "SELECT sync_claim IS NOT NULL OR next_sync_at > clock_timestamp() - interval '1 day' FROM account WHERE email='crowd@example.test' ORDER BY actor::text LIMIT 1"; }
for _ in $(seq 1 180); do [ "$(first)" != t ] || break; sleep .5; done
expect 'the turn of the member who waited longest, with a slow platform' "$(first)" t
echo "MEASURED slow platform: the member who waited longest had a turn after $(since "$(clock)" "$at") s"
run_phase background_crowd
docker restart -t 1 "$project-identity" >/dev/null
sql "UPDATE account SET status='connected', next_sync_at=clock_timestamp() + interval '1 day', sync_requested=false WHERE email='crowd@example.test'"
as_owner >/dev/null <<'SQL'
INSERT INTO submission SELECT (jsonb_populate_record(s, jsonb_build_object('id', gen_random_uuid(), 'actor', c.actor, 'account_id', c.id, 'draft_id', NULL,
    'subject', 'Crowd', 'status', CASE WHEN c.n <= 4 THEN 'sending' ELSE 'queued' END, 'phase', CASE WHEN c.n <= 4 THEN 'connecting' ELSE 'none' END,
    'claim', CASE WHEN c.n <= 4 THEN gen_random_uuid() END, 'lease_until', CASE WHEN c.n <= 4 THEN clock_timestamp() + interval '1 hour' END,
    'attempts', 0, 'error_code', NULL, 'not_before', clock_timestamp() - interval '1 hour'))).*
    FROM submission s, (SELECT id, actor, row_number() OVER (ORDER BY id) AS n FROM account WHERE email='crowd@example.test') c WHERE s.subject='Access held';
SQL
run_phase background_healthy
expect 'the messages for the server whose places are taken' "$(sql "SELECT count(*) FROM submission WHERE subject='Crowd' AND status='queued' AND attempts=0")" 316
sql "DELETE FROM submission WHERE subject='Crowd'; DELETE FROM actor_access x USING account a WHERE a.email='crowd@example.test' AND x.actor=a.actor; DELETE FROM account WHERE email='crowd@example.test'"
access_policy current
echo "PASS with 320 allowed members waiting longer, a requested synchronization began after $earlier others and a message for a healthy server was sent; with a slow platform the one who waited longest still had a turn"

# The check whether Mail is alive does not count mailboxes: it answers while the table that the count needs is locked.
locked() { sql "SELECT count(*) FROM pg_locks WHERE relation='actor_access'::regclass AND mode='AccessExclusiveLock' AND granted"; }
sql 'BEGIN; LOCK TABLE actor_access IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(30); COMMIT' >/dev/null &
lock=$!
for _ in $(seq 1 50); do [ "$(locked)" != 1 ] || break; sleep .2; done
expect 'the lock before the health check' "$(locked)" 1
run_phase background_health_locked
expect 'the lock after the health check' "$(locked)" 1
wait "$lock"
echo 'PASS health answers within a second while the table of the members is locked, with the figures of the last count'

# PRD 0093, E-16 (amended): a hosted mailbox works on while its owner is away, for as long as access is confirmed.
run_phase background_hosted
as_owner >/dev/null <<'SQL'
INSERT INTO hosting_organization (organization) VALUES ('org-first') ON CONFLICT DO NOTHING;
INSERT INTO hosted_domain (organization, id, name) VALUES ('org-first', '7b0a3f0e-5f0c-4a53-9a39-0f6c0f0d0098', 'access-hosted.test');
INSERT INTO hosted_mailbox (organization, id, domain_id, local_part, account)
    SELECT organization, id, '7b0a3f0e-5f0c-4a53-9a39-0f6c0f0d0098', 'access', actor FROM account WHERE email='access-send@example.test';
SQL
away() { sql "UPDATE actor_access SET authorized_at=clock_timestamp() - interval '20 minutes' WHERE actor='$alice'"; }
due_now() { sql "UPDATE submission SET not_before=clock_timestamp() WHERE subject='$1'"; }
away
due_now 'Access away'
until_relayed 'Access away' 60
expect 'the absence of the owner of a hosted mailbox' "$(member "authorized_at < clock_timestamp() - interval '15 minutes'")" t
# Without an answer it does not leave either.
docker pause "$project-authorization" >/dev/null
sleep 5
due_now 'Access withdrawn'
sleep 12
expect 'a scheduled message of a hosted mailbox while Authorization does not answer' "$(waiting 'Access withdrawn') $(member 'denied_at IS NULL')" '1 t'
access_policy grant
docker unpause "$project-authorization" >/dev/null
for _ in $(seq 1 60); do [ "$(member 'denied_at IS NOT NULL')" != t ] || break; sleep .5; done
sleep 6
expect 'a scheduled message of a hosted mailbox whose owner lost access' "$(waiting 'Access withdrawn')" 1
run_phase background_hosted_received
expect 'the denial of the owner of a hosted mailbox' "$(member 'denied_at IS NOT NULL')" t
sql "DELETE FROM hosted_mailbox WHERE local_part='access' AND organization='org-first'; DELETE FROM hosted_domain WHERE name='access-hosted.test'"
access_policy current
soon
until_relayed 'Access withdrawn' 60
echo 'PASS a scheduled message of a hosted mailbox leaves while its owner has been away for 20 minutes, and not without an answer from Authorization or after access is withdrawn'

# D-6: a day without access after a message was due. One message is an hour short of that.
run_phase background_late
withdrawn
for subject in 'Access late' 'Access almost'; do sql "UPDATE submission SET not_before=clock_timestamp() WHERE subject='$subject'"; done
denied() {
    for _ in $(seq 1 60); do
        [ "$(member 'denied_at IS NOT NULL')" != t ] || break
        sql "UPDATE account SET sync_requested=true WHERE email='access-sync@example.test' AND sync_claim IS NULL"
        sleep .5
    done
    expect "the denial before $1" "$(member 'denied_at IS NOT NULL')" t
}
denied 'a day has passed'
sql "UPDATE actor_access SET denied_at=denied_at - interval '30 hours' WHERE actor='$alice';
    UPDATE submission SET not_before=not_before - interval '25 hours' WHERE subject='Access late';
    UPDATE submission SET not_before=not_before - interval '23 hours' WHERE subject='Access almost'"
sleep 6
late() { sql "SELECT status || ' ' || coalesce(error_code, '-') || ' ' || attempts FROM submission WHERE subject='$1'"; }
expect 'a message that waited for more than a day without access' "$(late 'Access late')" 'failed ACCESS_PAUSED 0'
expect 'a message that waited for less than a day without access' "$(late 'Access almost')" 'scheduled - 0'
access_policy current
soon
until_relayed 'Access almost' 60
run_phase background_late_choice
echo 'PASS after a day without access a message is not sent late but returned to the member, who can send it once; a shorter wait ends with sending'

# The same when access returned while Mail was down: the member's own request, the first thing that Mail hears, does not make
# the messages leave after all, however many there are. Two more are claimed, as Mail leaves them when it stops while it returns
# or delivers them. Until these claims have ended the denial stays, because without it both would leave late.
access_policy grant
denied 'Mail stops'
docker stop -t 5 "$project-mail" "$project-replica" >/dev/null
as_owner <<SQL
INSERT INTO submission SELECT (jsonb_populate_record(s, jsonb_build_object('id', gen_random_uuid(), 'draft_id', NULL, 'message_id', 'late-' || n || '@access.example.test',
    'subject', 'Access many', 'status', 'queued', 'phase', 'none', 'claim', NULL, 'lease_until', NULL, 'attempts', 0, 'error_code', NULL,
    'not_before', clock_timestamp() - interval '25 hours'))).* FROM submission s, generate_series(1, 120) n WHERE s.subject='Access almost';
UPDATE submission SET subject='Access left', status='sending', phase=left_as.phase, claim=gen_random_uuid(), lease_until=clock_timestamp() + interval '10 minutes'
    FROM (VALUES ('late-1@access.example.test', 'none'), ('late-2@access.example.test', 'connecting')) left_as(message_id, phase) WHERE submission.message_id=left_as.message_id;
UPDATE actor_access SET denied_at=denied_at - interval '30 hours', checked_at=checked_at - interval '1 hour' WHERE actor='$alice';
SQL
access_policy current
docker start "$project-mail" "$project-replica" >/dev/null
run_phase background_late_many
for _ in $(seq 1 60); do [ "$(sql "SELECT count(*) FROM submission WHERE subject='Access many' AND status IN ('queued','scheduled','sending')")" != 0 ] || break; sleep .5; done
expect 'messages that waited for more than a day while Mail was down' "$(sql "SELECT status, error_code, attempts, count(*) FROM submission WHERE subject='Access many' GROUP BY 1, 2, 3")" 'failed|ACCESS_PAUSED|0|118'
expect 'the denial while two late messages are claimed' "$(member "denied_at IS NOT NULL, authorized_at > clock_timestamp() - interval '5 minutes'")" 't|t'
expect 'the two claimed messages' "$(sql "SELECT count(*) FROM submission WHERE subject='Access left' AND status='sending'")" 2
sql "UPDATE submission SET lease_until=clock_timestamp() WHERE subject='Access left'"
for _ in $(seq 1 60); do [ "$(member 'denied_at IS NULL')" != t ] || break; sleep .5; done
expect 'the denial after the last late message' "$(member 'denied_at IS NULL')" t
expect 'the two messages whose claims ended' "$(sql "SELECT status, error_code, count(*) FROM submission WHERE subject='Access left' GROUP BY 1, 2")" 'failed|ACCESS_PAUSED|2'
sql "DELETE FROM submission WHERE subject IN ('Access many', 'Access left')"
echo 'PASS 120 messages that waited for more than a day were returned to the member, although access came back while Mail was down and two of them were still claimed'

# Returning late messages may take long: here their one draft is locked. The member's request does not wait for that, and a
# denial that is recorded meanwhile is newer than the answer to this request. It stays.
run_phase background_newer
access_policy grant
denied 'access returns for a moment'
sql "BEGIN; SELECT FROM draft WHERE id=(SELECT draft_id FROM submission WHERE subject='Access newer') FOR UPDATE; SELECT pg_sleep(300); COMMIT" >/dev/null 2>&1 &
lock=$!
holder="FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep(300)%' AND state='active' AND pid <> pg_backend_pid()"
for _ in $(seq 1 50); do [ "$(sql "SELECT count(*) $holder")" != 1 ] || break; sleep .2; done
expect 'the lock on the draft' "$(sql "SELECT count(*) $holder")" 1
sql "UPDATE actor_access SET denied_at=clock_timestamp() - interval '30 hours', checked_at=clock_timestamp() WHERE actor='$alice';
    UPDATE submission SET not_before=clock_timestamp() - interval '25 hours' WHERE subject='Access newer'"
access_policy current
run_phase background_newer_request
sql "UPDATE actor_access SET checked_at=clock_timestamp() WHERE actor='$alice'"
expect 'the late message whose draft is locked' "$(late 'Access newer')" 'scheduled - 0'
sql "SELECT pg_cancel_backend(pid) $holder" >/dev/null
wait "$lock" || true
for _ in $(seq 1 60); do [ "$(late 'Access newer')" != 'failed ACCESS_PAUSED 0' ] || break; sleep .5; done
expect 'the late message after the lock' "$(late 'Access newer')" 'failed ACCESS_PAUSED 0'
sleep 3
expect 'a denial recorded while late messages were returned' "$(member 'denied_at IS NOT NULL')" t
soon
sql "UPDATE account SET sync_requested=true WHERE email='access-sync@example.test'"
for _ in $(seq 1 60); do [ "$(member 'denied_at IS NULL')" != t ] || break; sleep .5; done
expect 'the denial after a newer answer' "$(member 'denied_at IS NULL')" t
echo 'PASS a denial recorded while late messages are returned stays, and the request that began this did not wait for its end'

# R-6: nobody looks for a Sent copy while access is withdrawn. After more than a week the search starts anew, and one failed
# connection does not end it or delete the content. This mailbox is the one whose Sent copies Mail stores itself.
# When access returns, the searches for all messages sent before start as well. Each would hang on the paused server, one
# after the other, before this one has its turn. So another replica has claimed them until this is over.
access_policy grant
denied 'a week has passed'
elsewhere=$(cat /proc/sys/kernel/random/uuid)
docker pause "$project-server" >/dev/null
sql "UPDATE submission SET sent_copy='pending', copy='\\x00', reconcile_since=clock_timestamp() - interval '8 days', reconcile_next=clock_timestamp() - interval '8 days',
    reconcile_failures=0, claim=NULL, lease_until=NULL WHERE subject='Access healthy';
    UPDATE submission SET claim='$elsewhere', lease_until=clock_timestamp() + interval '1 hour'
    WHERE status IN ('relayed','unknown') AND sent_copy IN ('pending','appended') AND subject<>'Access healthy'"
access_policy current
soon
search() { sql "SELECT sent_copy, copy IS NOT NULL, reconcile_since > clock_timestamp() - interval '10 minutes', reconcile_failures FROM submission WHERE subject='Access healthy'"; }
for _ in $(seq 1 60); do case "$(search)" in pending*'|0') sleep 3 ;; *) break ;; esac; done
expect 'the search for a Sent copy after a week without access and one failed connection' "$(search)" 'pending|t|t|1'
docker unpause "$project-server" >/dev/null
sql "UPDATE submission SET sent_copy='reconciled', copy=NULL WHERE subject='Access healthy';
    UPDATE submission SET claim=NULL, lease_until=NULL WHERE claim='$elsewhere'"
echo 'PASS the search for a Sent copy starts anew when access returns after more than a week, and keeps the message'

run_phase background_remove
docker rm -f "$project-replica" >/dev/null
run_authority install-policy mail-test org-first "$(policy_revision)" "/fixture/$base_policy"
revision=$(policy_revision)
