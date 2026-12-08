-- Shared mailboxes: organization-wide access and individual delegation by single-use invitation.
ALTER TABLE account ADD COLUMN shared text NOT NULL DEFAULT 'none' CHECK (shared IN ('none','read','full'));
CREATE TABLE account_grant (
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    actor uuid NOT NULL,
    access text NOT NULL CHECK (access IN ('read','full')),
    label text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (account_id, actor)
);
CREATE INDEX account_grant_actor ON account_grant (actor);
CREATE TABLE account_invitation (
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    code_hash bytea PRIMARY KEY,
    access text NOT NULL CHECK (access IN ('read','full')),
    expires_at timestamptz NOT NULL
);
