-- PRD 0093, order step 9: moving a hosted domain between two installations of an engine without losing mail (E-25,
-- E-30 to E-33). Forward only: no earlier migration and no row is changed. A domain without a row of hosting_place has
-- one installation, the one the operator selected (engine::PRIMARY), which is its writer: every domain before this.

-- The fence number: one counter for the whole database, raised by every hold, switch and back-out in the transaction
-- that records it. An installation that has been told a number refuses a configuration that carries an older one.
CREATE TABLE hosting_fence (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    fence bigint NOT NULL CHECK (fence >= 0)
);
INSERT INTO hosting_fence (fence) VALUES (0);

-- Which installations hold a domain, which one writes, and whether it is open. A copy that is kept is a row that does
-- not write. The schema itself allows one writer for a domain, and lets nothing but the writer be open.
CREATE TABLE hosting_place (
    organization text NOT NULL,
    domain_id uuid NOT NULL,
    installation text NOT NULL CHECK (installation ~ '^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$'),
    writer boolean NOT NULL,
    open boolean NOT NULL,
    fence bigint NOT NULL CHECK (fence >= 0),
    -- Until when the copy of an installation that wrote before is kept. Removing it is a separate, confirmed action.
    kept_until timestamptz,
    PRIMARY KEY (organization, domain_id, installation),
    FOREIGN KEY (organization, domain_id) REFERENCES hosted_domain (organization, id),
    CHECK (writer OR NOT open),
    CHECK (kept_until IS NULL OR NOT writer)
);
CREATE UNIQUE INDEX hosting_place_writer ON hosting_place (organization, domain_id) WHERE writer;

-- One move of one domain, and the step it has reached: what a move that was interrupted goes on from.
--   copying      the source is open and is copied; it can still be cancelled
--   holding      the source is closed in Mail's tables, and has to confirm it
--   reconciling  both confirmed; the last copy and the comparison
--   opening      the switch is committed: the target is the writer and has to open
--   carrying     the target is open; the recipients that waited at the source are carried
--   cancelling   the source is the writer again and has to open
CREATE TABLE hosting_move (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    domain_id uuid NOT NULL,
    source text NOT NULL,
    target text NOT NULL,
    step text NOT NULL CHECK (step IN ('copying', 'holding', 'reconciling', 'opening', 'carrying', 'cancelling', 'done', 'cancelled')),
    fence bigint NOT NULL CHECK (fence >= 0),
    -- Why the move stopped the last time; a code, never content. NULL while nothing is wrong.
    stopped text CHECK (stopped ~ '^[a-z-]{3,40}$'),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    held_at timestamptz,
    switched_at timestamptz,
    -- When the writer of the outcome was open again: the length of the hold is opened_at - held_at.
    opened_at timestamptz,
    ended_at timestamptz,
    PRIMARY KEY (organization, id),
    FOREIGN KEY (organization, domain_id) REFERENCES hosted_domain (organization, id),
    CHECK (source <> target),
    CHECK ((step IN ('done', 'cancelled')) = (ended_at IS NOT NULL)),
    CHECK (step NOT IN ('opening', 'carrying', 'done') OR switched_at IS NOT NULL),
    CHECK (step NOT IN ('copying', 'holding', 'reconciling', 'cancelling', 'cancelled') OR switched_at IS NULL)
);
CREATE UNIQUE INDEX hosting_move_one ON hosting_move (organization) WHERE ended_at IS NULL;

-- A recipient that was outstanding at the hold. `id` is its delivery ID, issued here once. The source's queue
-- identifier finds the message there and is never compared across installations. The address is kept as a hash only.
--   pending   not handed to anybody since the hold
--   sending   handed over, and no answer recorded: a move that finds this after an interruption makes it unknown
--   carried   the target accepted it
--   unknown   it may have been delivered; held at the source, reported, and never sent again by itself
--   dropped   the operator decided that an unknown one is not sent again
CREATE TABLE hosting_move_recipient (
    organization text NOT NULL,
    move_id uuid NOT NULL,
    id uuid NOT NULL UNIQUE,
    queue_id text NOT NULL CHECK (queue_id ~ '^[A-Za-z0-9]{1,64}$'),
    arrived bigint NOT NULL,
    recipient_hash bytea NOT NULL CHECK (octet_length(recipient_hash) = 32),
    state text NOT NULL CHECK (state IN ('pending', 'sending', 'carried', 'unknown', 'dropped')),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, id),
    UNIQUE (organization, move_id, queue_id, arrived, recipient_hash),
    FOREIGN KEY (organization, move_id) REFERENCES hosting_move (organization, id)
);
CREATE INDEX hosting_move_recipient_open ON hosting_move_recipient (organization, move_id) WHERE state IN ('pending', 'sending', 'unknown');
