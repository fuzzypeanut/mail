-- PRD 0065: a claim on a submission has a token. Only its holder may renew it, start the message body or record a result.
-- Rows that are being sent during the upgrade have none; the expiry of their lease recovers them, as before.
ALTER TABLE submission ADD COLUMN claim uuid;
CREATE INDEX submission_sending ON submission (account_id) WHERE status = 'sending';

-- Messages are read in parts, which only works well on values that are not compressed.
ALTER TABLE submission ALTER COLUMN raw SET STORAGE EXTERNAL, ALTER COLUMN copy SET STORAGE EXTERNAL;
-- Large content is also written in parts, which are joined in the same transaction. Nothing stays here.
CREATE TABLE content_part (
    submission_id uuid NOT NULL,
    place integer NOT NULL,
    data bytea NOT NULL,
    PRIMARY KEY (submission_id, place)
);
ALTER TABLE content_part ALTER COLUMN data SET STORAGE EXTERNAL;
