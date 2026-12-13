-- Mail application schema. The runtime role receives DML through default privileges;
-- the audit and mutation journals are append-only for it.

CREATE TABLE account (
    organization text NOT NULL,
    actor uuid NOT NULL,
    id uuid PRIMARY KEY,
    revision bigint NOT NULL DEFAULT 1,
    display_name text NOT NULL,
    email text NOT NULL,
    provider text NOT NULL,
    imap_host text NOT NULL,
    imap_port integer NOT NULL CHECK (imap_port BETWEEN 1 AND 65535),
    imap_security text NOT NULL CHECK (imap_security IN ('tls','starttls')),
    smtp_host text NOT NULL,
    smtp_port integer NOT NULL CHECK (smtp_port BETWEEN 1 AND 65535),
    smtp_security text NOT NULL CHECK (smtp_security IN ('tls','starttls')),
    username text NOT NULL,
    sealed_credential bytea,
    sent_copy text NOT NULL DEFAULT 'append' CHECK (sent_copy IN ('append','server')),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','connected','syncing','error','credentials','disabled')),
    status_code text,
    last_sync_at timestamptz,
    next_sync_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    sync_requested boolean NOT NULL DEFAULT true,
    sync_lease_until timestamptz,
    keywords_supported boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (organization, actor, email)
);
CREATE INDEX account_owner ON account (organization, actor);
CREATE INDEX account_due ON account (next_sync_at) WHERE status <> 'disabled';

CREATE TABLE folder (
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    id uuid PRIMARY KEY,
    name text NOT NULL,
    display_name text NOT NULL,
    delimiter text,
    role text CHECK (role IN ('inbox','drafts','sent','archive','junk','trash','all','flagged')),
    selectable boolean NOT NULL DEFAULT true,
    uidvalidity bigint,
    uidnext bigint,
    highest_modseq bigint,
    synced_uid bigint NOT NULL DEFAULT 0,
    full_flags_at timestamptz,
    total integer NOT NULL DEFAULT 0,
    unread integer NOT NULL DEFAULT 0,
    last_sync_at timestamptz,
    present boolean NOT NULL DEFAULT true,
    UNIQUE (account_id, name)
);

CREATE TABLE message (
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    folder_id uuid NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
    id uuid PRIMARY KEY,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    modseq bigint,
    message_id text,
    thread_key text NOT NULL,
    subject text NOT NULL DEFAULT '',
    from_name text NOT NULL DEFAULT '',
    from_address text NOT NULL DEFAULT '',
    recipients jsonb NOT NULL DEFAULT '{}',
    sent_at timestamptz NOT NULL,
    size integer NOT NULL DEFAULT 0,
    seen boolean NOT NULL DEFAULT false,
    flagged boolean NOT NULL DEFAULT false,
    answered boolean NOT NULL DEFAULT false,
    keywords jsonb NOT NULL DEFAULT '[]',
    has_attachments boolean NOT NULL DEFAULT false,
    preview text NOT NULL DEFAULT '',
    body_state text NOT NULL DEFAULT 'pending' CHECK (body_state IN ('pending','cached','large','failed','expired')),
    body_text text,
    search tsvector,
    snoozed_until timestamptz,
    UNIQUE (folder_id, uidvalidity, uid)
);
CREATE INDEX message_folder_order ON message (folder_id, sent_at DESC, id DESC);
CREATE INDEX message_account_order ON message (account_id, sent_at DESC, id DESC);
CREATE INDEX message_thread ON message (account_id, thread_key);
CREATE INDEX message_message_id ON message (account_id, message_id);
CREATE INDEX message_pending_body ON message (account_id) WHERE body_state = 'pending';
CREATE INDEX message_search ON message USING gin (search);
CREATE INDEX message_keywords ON message USING gin (keywords);
CREATE INDEX message_snoozed ON message (snoozed_until) WHERE snoozed_until IS NOT NULL;

CREATE TABLE message_body (
    message_id uuid PRIMARY KEY REFERENCES message(id) ON DELETE CASCADE,
    raw bytea NOT NULL,
    cached_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE draft (
    organization text NOT NULL,
    actor uuid NOT NULL,
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    revision bigint NOT NULL DEFAULT 1,
    message_id text NOT NULL,
    to_addresses jsonb NOT NULL DEFAULT '[]',
    cc_addresses jsonb NOT NULL DEFAULT '[]',
    bcc_addresses jsonb NOT NULL DEFAULT '[]',
    subject text NOT NULL DEFAULT '',
    html text NOT NULL DEFAULT '',
    in_reply_to text,
    refs text[] NOT NULL DEFAULT '{}',
    source_message uuid,
    source_mode text CHECK (source_mode IN ('reply','reply-all','forward')),
    state text NOT NULL DEFAULT 'editing' CHECK (state IN ('editing','submitted')),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX draft_owner ON draft (organization, actor, updated_at DESC);

CREATE TABLE draft_attachment (
    draft_id uuid NOT NULL REFERENCES draft(id) ON DELETE CASCADE,
    id uuid PRIMARY KEY,
    filename text NOT NULL,
    content_type text NOT NULL,
    size integer NOT NULL CHECK (size >= 0),
    received integer NOT NULL DEFAULT 0,
    data bytea NOT NULL DEFAULT ''::bytea,
    content_id text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE submission (
    organization text NOT NULL,
    actor uuid NOT NULL,
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    draft_id uuid,
    message_id text NOT NULL,
    subject text NOT NULL,
    envelope_from text NOT NULL,
    envelope_to text[] NOT NULL,
    raw bytea,
    copy bytea,
    status text NOT NULL CHECK (status IN ('scheduled','queued','sending','relayed','failed','unknown','cancelled')),
    phase text NOT NULL DEFAULT 'none' CHECK (phase IN ('none','connecting','data')),
    attempts integer NOT NULL DEFAULT 0,
    error_code text,
    not_before timestamptz NOT NULL DEFAULT clock_timestamp(),
    sent_copy text NOT NULL DEFAULT 'pending' CHECK (sent_copy IN ('pending','appended','reconciled','missing','not-applicable')),
    lease_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (account_id, message_id)
);
CREATE INDEX submission_due ON submission (not_before) WHERE status IN ('queued','scheduled');
CREATE INDEX submission_reconcile ON submission (updated_at) WHERE status = 'relayed' AND sent_copy IN ('pending','appended');
CREATE INDEX submission_owner ON submission (organization, actor, created_at DESC);

-- Identifiers and outcomes only; never message content, addresses or credentials.
CREATE TABLE mail_audit (
    id bigserial PRIMARY KEY,
    organization text NOT NULL,
    actor uuid NOT NULL,
    action text NOT NULL,
    target uuid,
    outcome text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- The latest authorization evidence for background work on behalf of an actor.
CREATE TABLE actor_access (
    organization text NOT NULL,
    actor uuid NOT NULL,
    authorized_at timestamptz NOT NULL,
    denied_at timestamptz,
    PRIMARY KEY (organization, actor)
);

CREATE INDEX mail_audit_owner ON mail_audit (organization, actor, occurred_at DESC);

DO $$
DECLARE
    -- The runtime role: <database>_r when the deployment controller provisioned the database (PRD 0031),
    -- otherwise <database>_runtime for a database the operator provisioned with provision-db.sh.
    runtime name := coalesce((SELECT rolname FROM pg_roles WHERE rolname = current_database() || '_r'),
                             current_database() || '_runtime');
BEGIN
    EXECUTE format('REVOKE UPDATE, DELETE ON mail_audit FROM %1$I', runtime);
END $$;
