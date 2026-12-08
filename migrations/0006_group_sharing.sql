-- Group grants. Membership is never stored: it is checked with the scoped Authorization
-- group-membership contract on each request, and group-derived access fails closed.
CREATE TABLE account_group_grant (
    account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
    group_id text NOT NULL CHECK (length(group_id) BETWEEN 1 AND 128 AND group_id !~ '[[:cntrl:][:space:]]'),
    access text NOT NULL CHECK (access IN ('read','full')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (account_id, group_id)
);
CREATE INDEX account_group_grant_group ON account_group_grant (group_id);
