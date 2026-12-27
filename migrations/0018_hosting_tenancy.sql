-- PRD 0093, piece 8c-21 (review of pull request 56, three findings on what keeps organizations apart). Forward only:
-- nothing of migrations 0016 and 0017 is rewritten, and no row is changed.

-- An address is routed by its text: the transport keeps a queued message under the address it was accepted for, and the
-- store files it for whoever holds that address when the message is delivered. A mailbox that is removed leaves its
-- address free in the index hosted_mailbox_address (migration 0016), so a message accepted for the mailbox before and
-- still queued could be filed for a mailbox created afterwards under the same address, of another member or, after
-- the domain changed hands, of another organization. From here a removed mailbox holds its address until the engine
-- has confirmed that nothing it accepted for that address is still queued: drained_at is that confirmation, and the
-- hosting layer creates no mailbox under the address of a removed one without it (hosting::mailbox_create). A row
-- removed before this migration has none and is asked for like any other.
ALTER TABLE hosted_mailbox ADD COLUMN drained_at timestamptz;
ALTER TABLE hosted_mailbox ADD CONSTRAINT hosted_mailbox_drained CHECK (drained_at IS NULL OR removed_at IS NOT NULL);
-- The removed mailboxes whose address is still held, by the name before the @.
CREATE INDEX hosted_mailbox_held ON hosted_mailbox (local_part) WHERE removed_at IS NOT NULL AND drained_at IS NULL;

-- The name of a DKIM key (hosted_domain.dkim_key) names an operator secret, and every organization's names are read
-- from one directory of the filter. A name alone therefore let any organization sign with any key of the server.
-- From here a domain signs only with a key the server's administrator granted to that domain: one row for each grant,
-- of the organization's own domain row (its identifier, so a domain that is removed and added again has no grant), and
-- a key is granted to one domain only. No key material, only the name, as engine::KeyReference accepts it.
CREATE TABLE hosting_dkim_grant (
    organization text NOT NULL,
    domain_id uuid NOT NULL,
    key text NOT NULL CHECK (key ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    granted_by uuid NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization, domain_id, key),
    FOREIGN KEY (organization, domain_id) REFERENCES hosted_domain (organization, id)
);
CREATE UNIQUE INDEX hosting_dkim_grant_key ON hosting_dkim_grant (key);
