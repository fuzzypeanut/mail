-- Capability org.example.mail.scheduling 1.0.0 (prds/mail-calendar-delivery.md).
-- Operations are member-scoped and keep the request digest, so replays are idempotent across restarts.
CREATE TABLE scheduling_operation (
    organization text NOT NULL,
    actor uuid NOT NULL,
    operation_id uuid NOT NULL,
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    submission_id uuid NOT NULL UNIQUE REFERENCES submission(id) ON DELETE CASCADE,
    method text NOT NULL CHECK (method IN ('REQUEST','CANCEL','REPLY')),
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, actor, operation_id)
);

-- One counter row. Updating it inside the extracting transaction holds its lock until commit, so
-- reply positions become visible in increasing order and a cursor never skips a later commit.
CREATE TABLE scheduling_reply_position (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    position bigint NOT NULL
);
INSERT INTO scheduling_reply_position VALUES (true, 0);

-- Attendance claims extracted from Inbox iTIP REPLY messages. Unverified email claims; no content.
CREATE TABLE scheduling_reply (
    position bigint PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    source bytea NOT NULL,
    component integer NOT NULL,
    organizer text NOT NULL,
    uid text NOT NULL CHECK (length(uid) BETWEEN 1 AND 255),
    recurrence_id text,
    recurrence_zone text,
    sequence integer NOT NULL CHECK (sequence >= 0),
    dtstamp text NOT NULL,
    attendee text NOT NULL,
    partstat text NOT NULL CHECK (partstat IN ('ACCEPTED','TENTATIVE','DECLINED')),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (account_id, source, component)
);
CREATE INDEX scheduling_reply_account ON scheduling_reply (account_id, position);
CREATE INDEX scheduling_reply_received ON scheduling_reply (received_at);
