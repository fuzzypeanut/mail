-- Ordered filter rules per account, applied once to newly arriving Inbox messages.
CREATE TABLE rule_set (
    account_id uuid PRIMARY KEY REFERENCES account(id) ON DELETE CASCADE,
    revision bigint NOT NULL DEFAULT 1,
    rules jsonb NOT NULL DEFAULT '[]'
);
-- Existing and initially synchronized messages are not processed retroactively.
ALTER TABLE message ADD COLUMN rules_applied boolean NOT NULL DEFAULT true;
CREATE INDEX message_rules_pending ON message (folder_id) WHERE NOT rules_applied;
