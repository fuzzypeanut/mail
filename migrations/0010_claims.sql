-- PRD 0065: a claim on a submission has a token. Only its holder may renew it, start the message body or record a result.
-- Rows that are being sent during the upgrade have none; the expiry of their lease recovers them, as before.
ALTER TABLE submission ADD COLUMN claim uuid;
CREATE INDEX submission_sending ON submission (account_id) WHERE status = 'sending';

-- Messages are read in parts, which only works well on values that are not compressed.
ALTER TABLE submission ALTER COLUMN raw SET STORAGE EXTERNAL, ALTER COLUMN copy SET STORAGE EXTERNAL;
