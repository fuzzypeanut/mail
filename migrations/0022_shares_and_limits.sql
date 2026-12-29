-- A synchronization ends after some minutes. The folder with which the next one goes on, after the Inbox.
ALTER TABLE account ADD COLUMN sync_resume text;
-- The last synchronization ended with more to do. The next one is due at once, behind the others that are due.
ALTER TABLE account ADD COLUMN sync_continues boolean NOT NULL DEFAULT false;
-- A snoozed message that could not be returned to the Inbox is tried again then, and does not hold up the others.
ALTER TABLE message ADD COLUMN snooze_retry_at timestamptz;
-- Records of finished submissions are removed after 90 days, oldest first.
CREATE INDEX submission_finished ON submission (updated_at) WHERE status IN ('relayed','cancelled','failed','unknown');
