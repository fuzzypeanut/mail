# Sourced by run.sh: messages that a server gives Mail in a form that the database or the cleaner can not take. One such
# message keeps no other one from arriving.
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
