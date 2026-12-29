-- PRD 0098: the platform is asked whether a member may still use Mail before work is done without a request of theirs.
-- When it last said no. A denied member is asked about again once a minute, across all replicas.
ALTER TABLE actor_access ADD COLUMN checked_at timestamptz;
-- How often in a row a delivery was put back because nobody could say in time that it was still allowed.
ALTER TABLE submission ADD COLUMN put_back integer NOT NULL DEFAULT 0;
