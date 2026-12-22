-- PRD 0062: Sent-copy reconciliation keeps its own clock, so looking for a copy no longer changes updated_at.
-- reconcile_since: when this message's current search for a copy started. reconcile_next: earliest next attempt.
-- reconcile_failures: consecutive connection failures.
ALTER TABLE submission ADD COLUMN reconcile_since timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN reconcile_next timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN reconcile_failures integer NOT NULL DEFAULT 0;
-- The previous index did not cover unknown outcomes.
DROP INDEX submission_reconcile;
CREATE INDEX submission_reconcile ON submission (reconcile_next)
    WHERE status IN ('relayed','unknown') AND sent_copy IN ('pending','appended');
-- A delivered message whose search is over is never sent or appended again, so its content is not kept.
UPDATE submission SET raw=NULL, copy=NULL
    WHERE status='relayed' AND sent_copy IN ('reconciled','missing','not-applicable') AND (raw IS NOT NULL OR copy IS NOT NULL);
