-- Optional local retention of cached message content. Server mail is never deleted by retention.
ALTER TABLE account ADD COLUMN retention_days integer CHECK (retention_days IS NULL OR retention_days BETWEEN 7 AND 3650);
CREATE INDEX message_body_age ON message_body (cached_at);
