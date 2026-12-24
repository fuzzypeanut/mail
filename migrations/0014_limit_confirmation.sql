-- PRD 0067 with settings v1: a server limit below an organization's stored one needs a confirmation from the server
-- administrator who was shown the affected organizations. The confirmation is a digest over this value, which no client
-- ever sees and which every write of the row replaces, and over the exact change and the organizations it affects.
ALTER TABLE level_setting ADD COLUMN challenge uuid NOT NULL DEFAULT gen_random_uuid();
