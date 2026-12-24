-- PRD 0067 with settings v1 (platform PRD 0066): each member's own personal settings in an organization. Only the
-- personal blocked senders are stored so far; the server and organization levels follow with the platform's settings
-- permissions. A write names the revision it replaces, and a retried write with the same request ID gets the same answer.
CREATE TABLE personal_setting (
    organization text NOT NULL,
    actor uuid NOT NULL,
    revision bigint NOT NULL DEFAULT 0,
    -- The member has set the list, possibly to an empty one. Unset and empty differ in the settings snapshot.
    blocked_senders_set boolean NOT NULL DEFAULT false,
    PRIMARY KEY (organization, actor)
);
-- Entries as blocking::entry normalizes them, in the member's order, with when each was first added.
CREATE TABLE personal_blocked_sender (
    organization text NOT NULL,
    actor uuid NOT NULL,
    position integer NOT NULL,
    entry text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, actor, entry),
    FOREIGN KEY (organization, actor) REFERENCES personal_setting (organization, actor) ON DELETE CASCADE
);
-- Completed settings writes by request ID, scoped by route, organization and member, with the answer they got.
CREATE TABLE setting_request (
    organization text NOT NULL,
    actor uuid NOT NULL,
    route text NOT NULL,
    request_id uuid NOT NULL,
    digest bytea NOT NULL,
    response jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, actor, route, request_id)
);
CREATE INDEX setting_request_age ON setting_request (created_at);
-- A message whose From was blocked when it arrived in the Inbox. It waits there, hidden, until it has been moved to Junk,
-- and it is never passed to Calendar.
ALTER TABLE message ADD COLUMN blocked boolean NOT NULL DEFAULT false;
-- When Mail last tried to move a blocked message to Junk and it stayed in the Inbox (B-11). Pending blocked mail is tried
-- again in this order, so that messages that can't move do not hold up the ones that arrived after them.
ALTER TABLE message ADD COLUMN junk_tried_at timestamptz;
