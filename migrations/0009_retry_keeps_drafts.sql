-- PRD 0063: retrying a failed send never sends or deletes a draft that was edited after the failure.

-- The revision the draft had when the failure reopened it. NULL when unknown: such a submission can't be told apart from
-- one whose draft was edited, so it is not sent again while its draft exists.
ALTER TABLE submission ADD COLUMN draft_revision bigint;

-- A draft could be sent from another account after it had failed on one, which left the failed attempt behind. It must not
-- send the message a second time, whether or not its draft still exists.
UPDATE submission SET status='cancelled', raw=NULL, copy=NULL WHERE status='failed' AND draft_id IS NOT NULL
  AND EXISTS (SELECT FROM submission s WHERE s.draft_id=submission.draft_id AND s.status NOT IN ('failed','cancelled'));

-- A crash between recording a failure and reopening the draft left the draft locked.
UPDATE draft SET state='editing', revision=revision+1 WHERE state='submitted'
  AND EXISTS (SELECT FROM submission s WHERE s.draft_id=draft.id AND s.status='failed')
  AND NOT EXISTS (SELECT FROM submission s WHERE s.draft_id=draft.id AND s.status NOT IN ('failed','cancelled'));

-- Drafts of messages that were later found in Sent stayed stored and hidden.
DELETE FROM draft WHERE state='submitted'
  AND EXISTS (SELECT FROM submission s WHERE s.draft_id=draft.id AND s.status='relayed')
  AND NOT EXISTS (SELECT FROM submission s WHERE s.draft_id=draft.id AND s.status NOT IN ('relayed','failed','cancelled'));

-- A retry could be sending while its draft was still being edited. The draft is a different message from now on, so
-- sending it is not mistaken for a repeat of the retried one.
UPDATE draft SET message_id=replace(gen_random_uuid()::text,'-','') || '@' || split_part(message_id,'@',2) WHERE state='editing'
  AND EXISTS (SELECT FROM submission s WHERE s.account_id=draft.account_id AND s.message_id=draft.message_id
    AND s.status NOT IN ('failed','cancelled'));
