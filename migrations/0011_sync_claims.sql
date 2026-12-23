-- A synchronization holds its account with a token, as a delivery holds its submission (0010). Only the holder may renew
-- the reservation, change the cache or record a result. A reservation of an earlier version has no token and expires.
ALTER TABLE account ADD COLUMN sync_claim uuid;
-- The folder a rule started copying the message to on a server without MOVE. A retried move checks that folder first.
ALTER TABLE message ADD COLUMN move_target uuid;
