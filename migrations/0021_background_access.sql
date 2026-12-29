-- PRD 0098: the platform is asked whether a member may still use Mail before work is done without a request of theirs.
-- When it last said no. A denied member is asked about again once a minute, across all replicas.
ALTER TABLE actor_access ADD COLUMN checked_at timestamptz;
