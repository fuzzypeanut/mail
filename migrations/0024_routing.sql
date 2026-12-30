-- PRD 0099: a mailbox can belong to the organization, and its new mail can go to an installed application.
--
-- An organization's mailbox has no member. Its actor is the nil UUID, which no member can have, so that every query that asks
-- for a member's mailbox, or for a member's right to use Mail, finds nothing for it.
ALTER TABLE account ADD COLUMN owner text NOT NULL DEFAULT 'member' CHECK (owner IN ('member', 'organization'));
ALTER TABLE account ADD CONSTRAINT account_owner_is_no_member CHECK ((owner = 'organization') = (actor = '00000000-0000-0000-0000-000000000000'));
ALTER TABLE account ADD CONSTRAINT account_of_organization_not_shared CHECK (owner = 'member' OR shared = 'none');
ALTER TABLE account ADD CONSTRAINT account_in_organization UNIQUE (organization, id);
ALTER TABLE actor_access ADD CONSTRAINT actor_access_member CHECK (actor <> '00000000-0000-0000-0000-000000000000');

-- Work that Mail does by itself has no member to name.
ALTER TABLE mail_audit ALTER COLUMN actor DROP NOT NULL;

-- Which application gets the new mail of a mailbox. The destination is the receiver's own opaque ID. No label is kept.
CREATE TABLE mail_route (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    revision bigint NOT NULL DEFAULT 1,
    -- None once the route is removed.
    account_id uuid,
    provider text NOT NULL CHECK (provider ~ '^[a-z0-9][a-z0-9.-]{2,199}$'),
    interface_major integer NOT NULL CHECK (interface_major > 0),
    destination text NOT NULL CHECK (destination ~ '^[A-Za-z0-9._:-]{1,128}$'),
    -- The platform's grant for this receiver and destination. Without it nothing is synchronized, taken or delivered. A UUID as
    -- the platform writes it, here and below: it does not answer about another one.
    grant_id text CHECK (grant_id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'),
    mailbox_copy boolean NOT NULL DEFAULT false,
    attachments boolean NOT NULL DEFAULT true,
    -- What the administrator wants. What Mail found instead is blocked_code.
    state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'active', 'paused', 'removed')),
    blocked_code text,
    blocked_since timestamptz,
    -- Mail up to this UID was in the Inbox before the route was activated, under this UIDVALIDITY.
    from_uidvalidity bigint,
    from_uid bigint,
    -- When that was.
    from_at timestamptz,
    -- Mail up to this UID waited in the Inbox while the route had an earlier destination. A person decides about it.
    waited_uid bigint,
    -- When all new mail was last taken, and why some could not be.
    checked_at timestamptz,
    intake_code text,
    last_success_at timestamptz,
    activated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, id),
    FOREIGN KEY (organization, account_id) REFERENCES account (organization, id),
    CHECK ((state = 'removed') = (account_id IS NULL)),
    CHECK (state <> 'active' OR grant_id IS NOT NULL),
    CHECK (num_nulls(from_uidvalidity, from_uid, from_at) IN (0, 3)),
    CHECK (waited_uid IS NULL OR from_uid IS NOT NULL),
    CHECK ((blocked_code IS NULL) = (blocked_since IS NULL))
);
CREATE UNIQUE INDEX mail_route_source ON mail_route (account_id);
-- A grant is for one route, so that its withdrawal ends this route and no other.
CREATE UNIQUE INDEX mail_route_grant ON mail_route (organization, grant_id);

-- Applications may send from an organization's mailbox only after an administrator has opened it to them, and each needs a
-- grant of the platform for it.
ALTER TABLE account ADD COLUMN applications boolean NOT NULL DEFAULT false;
ALTER TABLE account ADD CONSTRAINT account_open_to_applications CHECK (owner = 'organization' OR NOT applications);

-- A message that an application sends has no member: the application and its grant take the member's place.
ALTER TABLE submission ADD COLUMN application text,
    ADD COLUMN grant_id text CHECK (grant_id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'),
    -- Since when it is due and the platform says no.
    ADD COLUMN ungranted_since timestamptz,
    -- The first message of its conversation, if it is not this one, and how often applications passed it on without a person.
    ADD COLUMN conversation uuid,
    ADD COLUMN hops integer NOT NULL DEFAULT 0;
ALTER TABLE submission ADD CONSTRAINT submission_sender CHECK ((application IS NOT NULL) = (actor = '00000000-0000-0000-0000-000000000000')
    AND (application IS NULL) = (grant_id IS NULL) AND (application IS NULL OR draft_id IS NULL));

-- What an application calls its message. The digest is that of its request: the same ID never sends another message.
CREATE TABLE application_message (
    organization text NOT NULL,
    application text NOT NULL,
    operation_id uuid NOT NULL,
    account_id uuid NOT NULL,
    submission_id uuid NOT NULL UNIQUE REFERENCES submission (id) ON DELETE CASCADE,
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    recipients integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, application, operation_id)
);
CREATE INDEX application_message_recent ON application_message (organization, created_at);

-- An attachment that an application uploads before its message.
CREATE TABLE application_attachment (
    organization text NOT NULL,
    application text NOT NULL,
    attachment_id uuid NOT NULL,
    account_id uuid NOT NULL,
    id uuid NOT NULL UNIQUE,
    size integer NOT NULL CHECK (size > 0),
    received integer NOT NULL DEFAULT 0 CHECK (received BETWEEN 0 AND size),
    data bytea NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, application, attachment_id),
    FOREIGN KEY (organization, account_id) REFERENCES account (organization, id) ON DELETE CASCADE
);
ALTER TABLE application_attachment ALTER COLUMN data SET STORAGE EXTERNAL;
CREATE INDEX application_attachment_old ON application_attachment (created_at);

-- Mail's own copy of a message that a route took. It does not follow the message cache. The row stays without its content, so
-- that the same message is not taken twice.
CREATE TABLE routed_message (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    route_id uuid NOT NULL,
    -- Where it was. No foreign key: the mailbox may be removed. None for a test message.
    account_id uuid,
    folder text,
    uidvalidity bigint,
    uid bigint,
    message_id text,
    -- What it says, to find a second copy (mime::digest), and its exact bytes.
    digest bytea CHECK (length(digest) = 32),
    raw_digest bytea CHECK (length(raw_digest) = 32),
    size integer NOT NULL CHECK (size >= 0),
    raw bytea,
    -- A synthetic message of an administrator.
    test boolean NOT NULL DEFAULT false,
    -- The first message of its conversation, which this route took or its application sent. From headers, which anybody can write: a hint only.
    conversation uuid,
    -- How often applications had passed on the conversation without a person when it arrived.
    hops integer NOT NULL DEFAULT 0,
    taken_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, id),
    FOREIGN KEY (organization, route_id) REFERENCES mail_route (organization, id),
    UNIQUE (account_id, folder, uidvalidity, uid),
    CHECK (num_nulls(account_id, folder, uidvalidity, uid) IN (0, 4))
);
ALTER TABLE routed_message ALTER COLUMN raw SET STORAGE EXTERNAL;
CREATE INDEX routed_message_identity ON routed_message (route_id, message_id);
CREATE INDEX routed_message_stored ON routed_message (organization) WHERE raw IS NOT NULL;

-- One logical delivery. Its ID is the operation ID for the receiver and stays the same for every attempt.
CREATE TABLE route_delivery (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    route_id uuid NOT NULL,
    route_revision bigint NOT NULL,
    message uuid NOT NULL,
    provider text NOT NULL,
    interface_major integer NOT NULL,
    destination text NOT NULL,
    grant_id text NOT NULL CHECK (grant_id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'),
    attachments boolean NOT NULL,
    -- SHA-256 of the message and of the choices above, made once: a repeated attempt has the same one, whatever version of
    -- Mail makes it. None without content.
    content_digest bytea CHECK (length(content_digest) = 32),
    status text NOT NULL CHECK (status IN ('held', 'queued', 'sending', 'accepted', 'failed', 'discarded')),
    hold_code text,
    error_code text,
    attempts integer NOT NULL DEFAULT 0,
    -- Whether the receiver ever got it, as far as Mail knows. A new round of attempts does not change that.
    tried boolean NOT NULL DEFAULT false,
    -- How often in a row the platform could not take the request.
    unanswered integer NOT NULL DEFAULT 0,
    not_before timestamptz NOT NULL DEFAULT clock_timestamp(),
    claim uuid,
    lease_until timestamptz,
    -- What the receiver calls its record.
    reference text CHECK (length(reference) <= 200 AND reference !~ '[[:cntrl:]]'),
    -- The delivery that this one took the place of. No foreign key: a data-only dump could not be restored in one pass.
    replaces uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, id),
    FOREIGN KEY (organization, route_id) REFERENCES mail_route (organization, id),
    FOREIGN KEY (organization, message) REFERENCES routed_message (organization, id),
    CHECK ((status = 'held') = (hold_code IS NOT NULL)),
    CHECK ((status = 'sending') = (claim IS NOT NULL)),
    CHECK ((claim IS NULL) = (lease_until IS NULL))
);
-- One delivery of a message counts at a time. A reassigned one is a new delivery, and the old one is discarded.
CREATE UNIQUE INDEX route_delivery_message ON route_delivery (message) WHERE status <> 'discarded';
CREATE INDEX route_delivery_due ON route_delivery (not_before) WHERE status = 'queued';
CREATE INDEX route_delivery_sending ON route_delivery (lease_until) WHERE status = 'sending';
CREATE INDEX route_delivery_route ON route_delivery (route_id, status, created_at DESC);
CREATE INDEX route_delivery_finished ON route_delivery (updated_at) WHERE status IN ('accepted', 'discarded');
