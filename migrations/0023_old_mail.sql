-- The Inbox's mail up to this UID was there when the first synchronization began, under this UIDVALIDITY. Rules and blocked
-- senders apply only to what arrived later. Empty until the next synchronization sets it: for an Inbox of an earlier version
-- from the last synchronization's UIDNEXT, so that old mail that was not taken in yet stays where it is.
ALTER TABLE folder ADD COLUMN old_uidvalidity bigint;
ALTER TABLE folder ADD COLUMN old_uid bigint;
