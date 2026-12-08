-- One validated preferences document per actor: reading and sending behavior, signatures and templates.
CREATE TABLE preference (
    organization text NOT NULL,
    actor uuid NOT NULL,
    revision bigint NOT NULL DEFAULT 1,
    value jsonb NOT NULL,
    PRIMARY KEY (organization, actor)
);
