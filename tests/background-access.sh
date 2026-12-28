# PRD 0098, sourced by run.sh: background work follows the member's current access to Mail. Two replicas share the database.
# Alice owns two mailboxes. One sends a message each second, the other is synchronized all the time. Each withdrawal is
# timed from its commit to the last message body that the relay received and the last synchronization that was stored.
sql() { as_owner <<<"$1"; }
# When the last policy was committed (its transaction began just before).
committed() { as_authority <<<"SELECT extract(epoch FROM max(occurred_at)) FROM policy_operator_journal WHERE organization_id='org-first'"; }
clock() { sql 'SELECT extract(epoch FROM clock_timestamp())'; }
policy_revision() { as_authority <<<"SELECT revision FROM organization_policy WHERE organization_id='org-first'"; }
access_policy() { run_authority install-policy mail-test org-first "$(policy_revision)" "/fixture/policy-access-$1" >/dev/null; }
alice=$(sql 'SELECT actor FROM account ORDER BY created_at LIMIT 1')
member() { sql "SELECT $1 FROM actor_access WHERE organization='org-first' AND actor='$alice'"; }
mailbox() { sql "SELECT $1 FROM account WHERE email='access-sync@example.test'"; }
waiting() { sql "SELECT count(*) FROM submission WHERE subject LIKE '$1' AND status IN ('queued','scheduled') AND attempts=0 AND error_code IS NULL"; }
unfinished() { sql "SELECT count(*) FROM submission WHERE subject LIKE '$1' AND status<>'relayed'"; }
start_sending() { sql "UPDATE submission s SET not_before=clock_timestamp() + make_interval(secs => n)
    FROM (SELECT id, row_number() OVER (ORDER BY subject) AS n FROM submission WHERE subject LIKE '$1') x WHERE x.id=s.id"; }
# The minute between two questions about a denied member is over.
soon() { sql "UPDATE actor_access SET denied_at=denied_at - interval '1 minute', checked_at=checked_at - interval '1 minute' WHERE denied_at IS NOT NULL"; }
# keep_syncing SECONDS: ask for a synchronization twice a second.
keep_syncing() { local end=$((SECONDS + $1)); while ((SECONDS < end)); do sql "UPDATE account SET sync_requested=true WHERE email='access-sync@example.test' AND sync_claim IS NULL"; sleep .5; done; }
last_body() { fixture background_last | tail -1; }
since() { awk -v a="$1" -v b="$2" 'BEGIN {d=a-b; printf "%.1f", d<0?0:d}'; }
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
for reason in grant member denied organization account; do
    run_phase background_sends "$reason"
    start_sending "Access $reason %"
    keep_syncing 5
    # Identity stops at the start of its restart, so that is when the account counts as disabled.
    at=$(clock)
    change_access withdraw "$reason"
    if [ "$reason" != account ]; then at=$(committed); fi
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
    until_relayed "Access $reason %" 100
    echo "MEASURED $reason: last message $sent s and last synchronization $synced s after the withdrawal; all $left waiting messages sent $(since "$(last_body)" "$at") s after its return"
    run_phase background_received "$reason"
done
docker logs "$project-mail" 2>&1 | grep -q 'mail background access: .*1 member' || { echo 'FAIL the log does not say that work is paused'; docker logs --tail 30 "$project-mail"; exit 1; }
! docker logs "$project-mail" 2>&1 | grep 'background access' | grep -q "$alice\|@" || { echo 'FAIL the log names a member'; exit 1; }
echo 'PASS every withdrawal stops sending and synchronization within 5 seconds on two replicas, loses no message, is logged without names, and ends when access returns'

# A slow SMTP server holds a delivery at its first recipient, and a slow IMAP server a synchronization, while access ends.
run_phase background_held
sql "UPDATE account SET sync_requested=true WHERE email='access-sync@example.test'"
for _ in $(seq 1 60); do [ "$(mailbox 'sync_claim IS NOT NULL')" != t ] || break; sleep .2; done
expect 'the held synchronization' "$(mailbox 'sync_claim IS NOT NULL')" t
access_policy grant
run_phase authority_passed
sleep 10
run_phase background_not_sent
expect 'a delivery held while access ended' "$(sql "SELECT status, attempts, phase FROM submission WHERE subject='Access held'")" 'queued|0|none'
expect 'a synchronization held while access ended' "$(mailbox "sync_claim IS NULL AND status='connected'")" t
fixture background_resume
access_policy current
soon
until_relayed 'Access held' 60
run_phase background_received held
echo 'PASS access that ends while a slow SMTP or IMAP server is waited for stops the message before its body and the synchronization at once'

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
    docker unpause "$project-$service" >/dev/null
    at=$(clock)
    until_relayed "Access $service %" 60
    echo "MEASURED $service: all messages sent $(since "$(last_body)" "$at") s after it returned"
    run_phase background_received "$service"
done
echo 'PASS without an answer from Identity or Authorization nothing is sent or synchronized, and nobody is recorded as denied'

# 150 members without access whose mailboxes have been due for longer.
as_owner <<'SQL'
CREATE TEMP TABLE stranger AS SELECT gen_random_uuid() AS actor FROM generate_series(1,150);
INSERT INTO actor_access (organization, actor, authorized_at) SELECT 'org-first', actor, clock_timestamp() FROM stranger;
INSERT INTO account SELECT (jsonb_populate_record(a, jsonb_build_object('id', gen_random_uuid(), 'actor', s.actor,
    'email', 'stranger@example.test', 'next_sync_at', clock_timestamp() - interval '1 day', 'last_sync_at', NULL))).*
    FROM account a, stranger s WHERE a.email='access-sync@example.test';
SQL
at=$(clock)
keep_syncing 12
within "$(since "$(clock)" "$(mailbox 'extract(epoch FROM last_sync_at)')")" 6 'the last synchronization beside 150 members without access'
expect 'members without access' "$(sql "SELECT count(*), count(x.denied_at), count(a.last_sync_at) FROM account a JOIN actor_access x USING (organization, actor) WHERE a.email='stranger@example.test'")" '150|150|0'
sql "DELETE FROM actor_access x USING account a WHERE a.email='stranger@example.test' AND x.actor=a.actor; DELETE FROM account WHERE email='stranger@example.test'"
echo 'PASS more than 100 members without access are all denied and do not hold up the others'

run_phase background_remove
docker rm -f "$project-replica" >/dev/null
run_authority install-policy mail-test org-first "$(policy_revision)" "/fixture/$base_policy"
revision=$(policy_revision)
