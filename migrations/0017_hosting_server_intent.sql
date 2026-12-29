-- PRD 0093, piece 8c-4 (review of pull request 50, finding 1): a change of the server's own values, the spam
-- sensitivity and the server's blocked senders, has a durable intent too. Until here such a change asked the engine
-- before it committed, so a crash or a lost answer could leave the engine with a value Mail's tables did not hold.
-- From here it commits like an organization's change (migration 0016, hosting_intent): its rows, its revision as a
-- target and one row below, and only then is the engine asked. The reconciler replays what is not settled
-- (hosting::reconcile). Forward only: nothing of migration 0016 is rewritten, and no row is changed.

-- A revision of the server that an engine refused and Mail took back, as hosting_revision has it. It was never in
-- force; its row stays, so that its number is never used again.
ALTER TABLE hosting_server_revision DROP CONSTRAINT hosting_server_revision_state_check;
ALTER TABLE hosting_server_revision ADD CONSTRAINT hosting_server_revision_state_check CHECK (state IN ('target', 'pending', 'active', 'refused'));

-- The generation an engine acknowledged for a revision of the server: its own number (engine_revision) and the content
-- hash of the revision it made for that change. As for an organization, a revision of the server is active only while
-- every part of the engine reports that number with that hash in force, or a later pair in the server's own record.
-- Empty on a revision that was recorded before this migration: such a revision is never proven by a generation.
ALTER TABLE hosting_server_revision ADD COLUMN engine_hash bytea CHECK (octet_length(engine_hash) = 32);

-- The intent to tell the engine about one change of the server. It belongs to no organization: it has no organization
-- in its key, and it is asked again under the server's proof and no other. It holds the operation, the server's
-- revision the change made, and the administrator whom Authorization admitted for it with that administrator's own
-- organization, which is where the audit records of the change are kept and nothing else. No value: what the engine
-- is told is read from hosting_server and hosting_server_blocked. The states and `outstanding` are those of
-- hosting_intent.
CREATE TABLE hosting_server_intent (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL UNIQUE REFERENCES hosting_server_revision (revision),
    operation text NOT NULL CHECK (operation IN ('hosting.sensitivity.set', 'hosting.blocked.server.set')),
    actor uuid NOT NULL,
    administrator text NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'acknowledged', 'refused')),
    outstanding boolean NOT NULL DEFAULT false,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    settled_at timestamptz,
    CHECK ((state = 'pending') = (settled_at IS NULL))
);
-- What the reconciler replays, in the order of the server's revisions.
CREATE INDEX hosting_server_intent_unsettled ON hosting_server_intent (revision) WHERE state = 'pending';

-- What a change of the server replaced: the sensitivity at position 0, or the server's list in its order. Kept with
-- the intent while it is pending and removed when it is settled. If the engine refuses the change, Mail puts the value
-- back from these rows. The same kind of value as the tables it was read from, and never in an audit record.
CREATE TABLE hosting_server_intent_before (
    id uuid NOT NULL REFERENCES hosting_server_intent (id),
    position integer NOT NULL CHECK (position >= 0 AND position < 10000),
    value text NOT NULL CHECK (value !~ '[[:space:][:cntrl:]]' AND length(value) BETWEEN 1 AND 320),
    PRIMARY KEY (id, position)
);
