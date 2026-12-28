-- PRD 0093, piece 8c-32 (review of pull request 84): what an operator does to the whole mail engine is recorded for the
-- installation, also when it concerns no organization Mail knows. Forward only: no earlier migration and no row is changed.

-- The release of the mail that a restored transport holds back. One row before the engine is asked and one with the
-- result, joined by the operation; mail_audit has the same operation as the target for each organization concerned.
-- Identifiers, a number and outcomes only; never an address, a queue identifier or anything of a message.
CREATE TABLE hosting_operator_audit (
    id bigserial PRIMARY KEY,
    operation uuid NOT NULL,
    action text NOT NULL CHECK (action ~ '^hosting[.][a-z.-]{1,60}$'),
    -- SHA-256 of the list the operator reviewed.
    review text NOT NULL CHECK (review ~ '^[0-9a-f]{64}$'),
    messages bigint NOT NULL CHECK (messages >= 0),
    outcome text NOT NULL CHECK (outcome IN ('intent', 'success', 'refused', 'unknown')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (operation, outcome)
);

DO $$
DECLARE
    runtime name := coalesce((SELECT rolname FROM pg_roles WHERE rolname = current_database() || '_r'),
                             current_database() || '_runtime');
BEGIN
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON hosting_operator_audit FROM %1$I', runtime);
END $$;
