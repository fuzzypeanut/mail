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
