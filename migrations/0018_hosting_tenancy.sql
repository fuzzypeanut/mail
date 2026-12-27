-- PRD 0093, piece 8c-21 (review of pull request 56, three findings on what keeps organizations apart). Forward only:
-- nothing of migrations 0016 and 0017 is rewritten, and no row is changed.

-- Nothing here is for the first finding (mail queued for a removed mailbox reaching a new holder of its address): that
-- is closed in the rendered configuration, which binds a message to its mailbox's identifier when it is accepted
-- (engine::a::render), and needs no column.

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
