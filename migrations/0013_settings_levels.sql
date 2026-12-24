-- PRD 0067 with settings v1 (platform PRD 0066): the server and organization levels. The server level is one row for the
-- installation, with an empty organization; an organization's row is its own. A write names the revision it replaces.
-- Every read and write of these rows is authorized by the platform's settings permission check for that request.
CREATE TABLE level_setting (
    level text NOT NULL CHECK (level IN ('server', 'organization')),
    organization text NOT NULL,
    revision bigint NOT NULL DEFAULT 0,
    -- A list that is set, possibly to an empty one. Unset and empty differ in the settings snapshot.
    blocked_senders_set boolean NOT NULL DEFAULT false,
    domains_set boolean NOT NULL DEFAULT false,
    -- The most days a mailbox may keep downloaded content (rule: limit). Never a minimum.
    retention_max integer CHECK (retention_max IS NULL OR retention_max BETWEEN 7 AND 3650),
    -- New-mail notifications (rule: override). A locked value ends the choice of the levels below.
    notifications boolean,
    notifications_locked boolean NOT NULL DEFAULT false,
    PRIMARY KEY (level, organization),
    CHECK ((level = 'server') = (organization = '')),
    CHECK (notifications IS NOT NULL OR NOT notifications_locked)
);
-- The server's row always exists, so that a write at either level can lock it and see the other level's limits.
INSERT INTO level_setting (level, organization) VALUES ('server', '');
-- Entries of the two lists: blocked senders as blocking::entry normalizes them, and mail domains. Each keeps its order
-- and when it was first added.
CREATE TABLE level_entry (
    level text NOT NULL,
    organization text NOT NULL,
    list text NOT NULL CHECK (list IN ('blocked', 'domain')),
    position integer NOT NULL,
    entry text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (level, organization, list, entry),
    FOREIGN KEY (level, organization) REFERENCES level_setting (level, organization) ON DELETE CASCADE
);
