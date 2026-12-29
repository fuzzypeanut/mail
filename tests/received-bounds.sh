# Sourced by run.sh: messages that a server gives Mail in a form that the database or the cleaner can not take, and how much
# memory reading large messages takes. One such message keeps no other one from arriving, and Mail stays within its memory.
received() {
    docker run --rm --network "$network" --user 999:999 -v "$root/client:/fixture" -v "$root/mailserver:/mailserver:ro" \
        -v "$tests:/tests:ro" -e FP_PROJECT="$project" -e FP_TEST_PROVIDER="$provider" "$python" python -B /tests/received_bounds.py "$@" || { on_failure; exit 1; }
}
# The values themselves are made storable by Mail. These two checks stand for whatever else a database may refuse.
as_owner >/dev/null <<'SQL'
ALTER TABLE message ADD CONSTRAINT test_header CHECK (subject <> 'Received refused header');
ALTER TABLE message ADD CONSTRAINT test_content CHECK (body_text NOT LIKE 'Refused content%');
SQL
received values
expect 'a message whose header the database refuses, after it was opened' "$(as_owner <<<"SELECT count(*), min(body_state), bool_and(thread_key=id::text) FROM message WHERE subject='' AND from_address=''")" '1|cached|t'
expect 'parts of content that stayed' "$(as_owner <<<'SELECT count(*) FROM content_part')" 0
as_owner >/dev/null <<<'ALTER TABLE message DROP CONSTRAINT test_header, DROP CONSTRAINT test_content'
echo 'PASS messages with values that the database refuses are stored without them or set aside, and every other message arrives'
received costly
echo 'PASS costly markup is shown as text, and Mail answers others meanwhile'

received headers
docker restart "$project-mail" >/dev/null
received headers_after
[ "$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}} {{.State.Running}}' "$project-mail")" = 'false 0 true' ] || { echo 'FAIL Mail ran out of memory'; exit 1; }
echo 'PASS a message whose header is over the limits is listed, downloaded, moved and deleted, and Mail and the messages after it go on, also after a restart'

docker run -d --name "$project-dovecot" --network "$network" --network-alias dovecot --memory 512m --cpus 1 \
    -e USER_PASSWORD=perf-secret -v "$root/mailserver/dovecot.crt:/etc/dovecot/ssl/tls.crt:ro" \
    -v "$root/mailserver/dovecot.key:/etc/dovecot/ssl/tls.key:ro" "$dovecot" >/dev/null
received large
peak() {
    local id path
    id=$(docker inspect -f '{{.Id}}' "$project-mail")
    path=$(find /sys/fs/cgroup -type d -name "*$id*" 2>/dev/null | head -1)
    echo $(($(cat "$path/memory.peak") / 1048576))
}
received members
run_authority install-policy mail-test org-first 1 /fixture/policy-org-first-members
received mixed_prepare
for kind in read_one read_many shapes mixed; do
    # Restarted, so that the peak is that of this phase.
    [ "$kind" != mixed ] || run_phase largest
    docker restart "$project-mail" >/dev/null
    received "$kind"
    [ "$kind" != mixed ] || run_phase largest_due
    echo "MEASURE Mail's peak memory ($kind): $(peak) MiB of 256"
done
[ "$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}} {{.State.Running}}' "$project-mail")" = 'false 0 true' ] || { echo 'FAIL Mail ran out of memory'; exit 1; }
echo 'PASS eight readers of messages of almost 50 MiB at the same time are answered, and ten members with uploads, long lists and large messages while eight of the largest messages are sent, within the memory of Mail'
