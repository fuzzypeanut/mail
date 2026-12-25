-- PRD 0093, Mail's own state for hosted mail (Engine A first slice). Mail's database is the authority for hosted domains,
-- mailboxes and credentials; an engine is told and holds mail and working state only. Nothing here is read or written
-- while no engine is selected, which is the default.
--
-- Organizations are kept apart by the schema: every row carries its organization, every primary key starts with it, and
-- every reference includes it. A row of one organization can therefore not point at a row of another (E-15).
-- Migration 0015 belongs to PRD 0067 and is not merged; these numbers do not depend on each other.

-- One row for each organization that hosts mail: the lock that orders its changes, and its last revision number.
-- Revision numbers are an organization's own, so that one organization learns nothing from another's changes.
CREATE TABLE hosting_organization (
    organization text PRIMARY KEY CHECK (organization <> ''),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- A hosted domain belongs to exactly one organization. A removed domain keeps its row, so that its identifier is never
-- used again; its name is free for a new row. A domain that is not verified accepts no mail.
CREATE TABLE hosted_domain (
    organization text NOT NULL REFERENCES hosting_organization (organization),
    id uuid NOT NULL UNIQUE,
    -- The ASCII form, lower case, as engine::Domain accepts it. Never configuration text.
    name text NOT NULL CHECK (name ~ '^[a-z0-9.-]{3,253}$'),
    verification text NOT NULL DEFAULT 'unverified' CHECK (verification IN ('unverified', 'verified')),
    verified_at timestamptz,
    disabled boolean NOT NULL DEFAULT false,
    removed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, id),
    CHECK ((verification = 'verified') = (verified_at IS NOT NULL))
);
-- No two organizations, and no two rows of one, hold the same name at once. Overlapping names of two organizations are
-- refused by the service under one lock (hosting::domain_add).
CREATE UNIQUE INDEX hosted_domain_name ON hosted_domain (name) WHERE removed_at IS NULL;

-- A mailbox of a member (a platform account) in a domain of the same organization. Its identifier is immutable and
-- names its storage; the address never does. A removed mailbox keeps its row for the same reason as a domain.
CREATE TABLE hosted_mailbox (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    domain_id uuid NOT NULL,
    -- A plain local part, as engine::Address accepts it.
    local_part text NOT NULL CHECK (local_part ~ '^[a-z0-9._+-]{1,64}$'),
    account uuid NOT NULL,
    disabled boolean NOT NULL DEFAULT false,
    removed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, id),
    FOREIGN KEY (organization, domain_id) REFERENCES hosted_domain (organization, id)
);
CREATE UNIQUE INDEX hosted_mailbox_address ON hosted_mailbox (domain_id, local_part) WHERE removed_at IS NULL;
-- Provisional: one mailbox for a member in a domain.
CREATE UNIQUE INDEX hosted_mailbox_member ON hosted_mailbox (organization, account, domain_id) WHERE removed_at IS NULL;

-- What a client presents to reach a mailbox: a salted Argon2id hash and when and by whom it was issued and revoked. Never the
-- secret, sealed or not. A revocation counts only once the engine confirmed it (confirmed_at); until then it is recorded
-- and Mail itself refuses the credential.
CREATE TABLE hosted_credential (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    mailbox_id uuid NOT NULL,
    scheme text NOT NULL CHECK (scheme IN ('argon2id')),
    -- The standard PHC string of Argon2id, version 19, which Dovecot's ARGON2ID scheme checks as it is: the costs, at
    -- least 8 bytes of salt and 32 bytes of hash, in base64 without padding.
    hash text NOT NULL CHECK (hash ~ '^\$argon2id\$v=19\$m=[1-9][0-9]{0,6},t=[1-9][0-9]?,p=[1-9][0-9]?\$[A-Za-z0-9+/]{11,128}\$[A-Za-z0-9+/]{43,128}$'),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    issued_by uuid NOT NULL,
    revoked_at timestamptz,
    revoked_by uuid,
    -- The revision that recorded the revocation.
    revoked_revision bigint,
    confirmed_at timestamptz,
    PRIMARY KEY (organization, id),
    FOREIGN KEY (organization, mailbox_id) REFERENCES hosted_mailbox (organization, id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL) AND (revoked_at IS NULL) = (revoked_revision IS NULL)),
    CHECK (confirmed_at IS NULL OR revoked_at IS NOT NULL)
);
-- Provisional: one credential in use for a mailbox.
CREATE UNIQUE INDEX hosted_credential_live ON hosted_credential (mailbox_id) WHERE revoked_at IS NULL;

-- The configuration revisions of an organization, one for each accepted change. The newest row is the target: what
-- Mail's tables say. 'target' means no engine has confirmed it, 'pending' that the engine has it and it is not in force,
-- 'active' that the engine confirmed it in force. The revision in force is the newest one up to which every revision is
-- active. Pending never counts. The content hash is over the organization's domains, mailboxes and credentials in use.
CREATE TABLE hosting_revision (
    organization text NOT NULL REFERENCES hosting_organization (organization),
    revision bigint NOT NULL CHECK (revision > 0),
    state text NOT NULL CHECK (state IN ('target', 'pending', 'active')),
    content_hash bytea NOT NULL CHECK (octet_length(content_hash) = 32),
    -- The engine's own number for the change, which is not an organization's.
    engine_revision bigint CHECK (engine_revision >= 0),
    operation text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    activated_at timestamptz,
    PRIMARY KEY (organization, revision),
    CHECK ((state = 'active') = (activated_at IS NOT NULL))
);

-- A delivery ID names one accepted delivery of one message to one mailbox and never changes. The engine's own queue
-- identifier is only a way to find the message in that engine: it is kept beside the delivery ID with the engine and the
-- fence number, and deliveries are never compared by it. No message, subject, body or address.
CREATE TABLE hosted_delivery (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    mailbox_id uuid NOT NULL,
    engine text NOT NULL CHECK (engine ~ '^[a-z0-9-]{1,64}$'),
    engine_queue_id text CHECK (engine_queue_id ~ '^[A-Za-z0-9]{1,64}$'),
    fence bigint NOT NULL DEFAULT 0 CHECK (fence >= 0),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, id),
    FOREIGN KEY (organization, mailbox_id) REFERENCES hosted_mailbox (organization, id)
);
CREATE INDEX hosted_delivery_mailbox ON hosted_delivery (organization, mailbox_id, accepted_at DESC);

-- The audit record of an engine operation also names the configuration revision (PRD 0093, "Audit"). Earlier records
-- and those of every other operation have none.
ALTER TABLE mail_audit ADD COLUMN revision bigint;

-- Review of the hosting state (PRD 0093, the acknowledgement of a revision). The statements from here on were added
-- after the tables above and change nothing in them but what they name.

-- The generation an engine acknowledged for a revision: its own number (engine_revision, above) and the content hash of
-- the revision it made for that change. A revision is active only while every part of the engine reports that number
-- with that hash in force, or a later pair in this organization's own record. A higher number alone proves nothing.
ALTER TABLE hosting_revision ADD COLUMN engine_hash bytea CHECK (octet_length(engine_hash) = 32);

-- Review of the hosting state (PRD 0093, durable intent). Mail commits what it wants before it asks an engine: the rows
-- above, the revision as a target, and one row here. The engine's answer is recorded afterwards. A crash or a failed
-- commit in between leaves a row that the reconciler replays (hosting::reconcile).

-- A revision that an engine refused and Mail took back. It was never in force and is not one of the organization's
-- revisions any more; its row stays, so that its number is never used again.
ALTER TABLE hosting_revision DROP CONSTRAINT hosting_revision_state_check;
ALTER TABLE hosting_revision ADD CONSTRAINT hosting_revision_state_check CHECK (state IN ('target', 'pending', 'active', 'refused'));

-- The intent to tell the engine about one change: the operation, the revision it made, the identifier of the domain,
-- mailbox or credential, and the administrator whom Authorization admitted for it. No name, address, secret, hash or
-- content: what the engine is told is read from the tables above by the identifier. 'pending' means the engine is not
-- known to have the change, and nothing treats it as in force; 'acknowledged' that the engine answered that it has it
-- (for a revocation: confirmed it); 'refused' that the engine refused and Mail took the change back. outstanding: the
-- engine was asked and its answer was not recorded, so it may have the change.
CREATE TABLE hosting_intent (
    organization text NOT NULL,
    id uuid NOT NULL UNIQUE,
    revision bigint NOT NULL,
    operation text NOT NULL CHECK (operation IN ('hosting.domain.add', 'hosting.domain.verify', 'hosting.domain.disable', 'hosting.domain.remove',
        'hosting.mailbox.create', 'hosting.mailbox.disable', 'hosting.mailbox.restore', 'hosting.mailbox.remove', 'hosting.credential.issue', 'hosting.credential.revoke')),
    target uuid NOT NULL,
    actor uuid NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'acknowledged', 'refused')),
    outstanding boolean NOT NULL DEFAULT false,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    settled_at timestamptz,
    PRIMARY KEY (organization, id),
    UNIQUE (organization, revision),
    FOREIGN KEY (organization, revision) REFERENCES hosting_revision (organization, revision),
    CHECK ((state = 'pending') = (settled_at IS NULL))
);
-- What the reconciler replays, in the order of the revisions.
CREATE INDEX hosting_intent_unsettled ON hosting_intent (organization, revision) WHERE state = 'pending';
