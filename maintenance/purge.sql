-- Apply once, as Mail's migration role. The platform's data-owner worker (components/deploy/data-owner/purge.sh) signs the
-- Registry receipt only after this operation has committed. See README.md in this directory.
BEGIN;
CREATE SCHEMA fp_retained;
REVOKE ALL ON SCHEMA fp_retained FROM PUBLIC;

CREATE TABLE fp_retained.mail_scope (
    organization text NOT NULL CHECK (organization <> ''),
    scope_id text NOT NULL,
    held boolean NOT NULL DEFAULT false,
    retired_at timestamptz,
    PRIMARY KEY (organization, scope_id)
);
CREATE UNIQUE INDEX mail_one_live_scope ON fp_retained.mail_scope (organization) WHERE retired_at IS NULL;

CREATE TABLE fp_retained.mail_purge_grant (
    plan_hash text PRIMARY KEY CHECK (plan_hash ~ '^[A-Za-z0-9_-]{43}$'),
    organization text NOT NULL,
    scope_id text NOT NULL,
    approved_by name NOT NULL DEFAULT session_user,
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz,
    completed_by name,
    FOREIGN KEY (organization, scope_id) REFERENCES fp_retained.mail_scope
);
REVOKE ALL ON ALL TABLES IN SCHEMA fp_retained FROM PUBLIC;

CREATE OR REPLACE FUNCTION fp_retained.purge(plan text, org text, plugin text, scope text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    -- Every table of Mail is in exactly one of these lists. A migration that adds a table adds it here too.
    -- Rows that name their organization, in an order that the foreign keys allow.
    by_organization CONSTANT text[] := ARRAY['scheduling_operation', 'application_message', 'application_attachment', 'submission', 'draft', 'route_delivery', 'routed_message', 'mail_route', 'account', 'preference',
        'personal_blocked_sender', 'personal_setting', 'setting_request', 'level_entry', 'level_setting', 'actor_access',
        'mail_audit'];
    -- Rows that go with their account, message or draft by ON DELETE CASCADE.
    by_cascade CONSTANT text[] := ARRAY['folder', 'message', 'message_body', 'draft_attachment', 'rule_set', 'account_grant',
        'account_invitation', 'account_group_grant', 'scheduling_reply'];
    -- Parts of a submission's content while it is written. They name neither an organization nor, by a foreign key, their
    -- submission.
    by_submission CONSTANT text[] := ARRAY['content_part'];
    -- Hosted mail (PRD 0093). Its messages are in the engine's mail store, which this operation cannot delete.
    hosting CONSTANT text[] := ARRAY['hosting_organization', 'hosted_domain', 'hosted_mailbox', 'hosted_credential',
        'hosting_revision', 'hosted_blocked_organization', 'hosted_blocked_personal', 'hosted_delivery', 'hosting_intent',
        'hosting_intent_before', 'hosting_dkim_grant', 'hosting_place', 'hosting_move', 'hosting_move_recipient'];
    -- Rows of the whole installation: the server's hosting settings and their journals, two counters, the applied migrations.
    kept CONSTANT text[] := ARRAY['hosting_server', 'hosting_server_blocked', 'hosting_server_revision',
        'hosting_server_intent', 'hosting_server_intent_before', 'hosting_operator_audit', 'hosting_fence',
        'scheduling_reply_position', '_sqlx_migrations'];
    known CONSTANT text[] := by_organization || by_cascade || by_submission || hosting || kept;
    approved fp_retained.mail_purge_grant%ROWTYPE;
    target fp_retained.mail_scope%ROWTYPE;
    present text[];
    different text;
    relation text;
    remains boolean;
BEGIN
    IF plugin IS DISTINCT FROM 'org.fuzzypeanut.mail' THEN
        RAISE EXCEPTION 'purge application denied';
    END IF;

    SELECT * INTO approved FROM fp_retained.mail_purge_grant WHERE plan_hash = plan FOR UPDATE;
    IF NOT FOUND OR (approved.organization, approved.scope_id) IS DISTINCT FROM (org, scope) THEN
        RAISE EXCEPTION 'purge scope or owner authorization denied';
    END IF;

    SELECT * INTO STRICT target FROM fp_retained.mail_scope WHERE organization = org AND scope_id = scope FOR UPDATE;
    IF approved.completed_at IS NOT NULL THEN
        -- A receipt lost after the commit can be had again, without touching data of a later scope.
        RETURN 'fp.retained-purge.v1/deleted/' || plan;
    END IF;
    IF target.held OR target.retired_at IS NOT NULL THEN
        RAISE EXCEPTION 'scope held or already retired';
    END IF;

    SELECT coalesce(array_agg(c.relname::text), '{}') INTO present FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'f', 'm');
    SELECT string_agg(name, ', ' ORDER BY name) INTO different FROM unnest(present) name WHERE name <> ALL (known);
    IF different IS NOT NULL THEN
        RAISE EXCEPTION 'purge does not know these tables: %', different;
    END IF;
    SELECT string_agg(name, ', ' ORDER BY name) INTO different FROM unnest(known) name WHERE name <> ALL (present);
    IF different IS NOT NULL THEN
        RAISE EXCEPTION 'purge misses these tables: %', different;
    END IF;

    -- The Registry's withdrawal and cleanup come before the owner's authorization. Fail, to be tried again, when another
    -- transaction is writing. The locks are held through the commit.
    FOREACH relation IN ARRAY by_organization || by_cascade || by_submission || hosting || ARRAY['hosting_server_intent'] LOOP
        EXECUTE format('LOCK TABLE public.%I IN SHARE ROW EXCLUSIVE MODE NOWAIT', relation);
    END LOOP;

    FOREACH relation IN ARRAY hosting LOOP
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM public.%I WHERE organization = $1)', relation) INTO remains USING org;
        IF remains THEN
            RAISE EXCEPTION 'the organization has hosted mail, which this purge does not delete: %', relation;
        END IF;
    END LOOP;
    -- The server's journal is kept, and names the organization of the administrator who made each change.
    IF EXISTS (SELECT 1 FROM public.hosting_server_intent WHERE administrator = org) THEN
        RAISE EXCEPTION 'the journal of the server''s hosting settings names the organization: hosting_server_intent';
    END IF;

    DELETE FROM public.content_part WHERE submission_id IN (SELECT id FROM public.submission WHERE organization = org);
    -- The stored answers to writes of the server's settings name no organization, only the administrator. One who is a member
    -- of another organization too loses only the exact retry of a write of the last seven days.
    DELETE FROM public.setting_request WHERE organization = '' AND actor IN (SELECT actor FROM public.actor_access WHERE organization = org);
    FOREACH relation IN ARRAY by_organization LOOP
        EXECUTE format('DELETE FROM public.%I WHERE organization = $1', relation) USING org;
    END LOOP;

    -- The rows of by_cascade cannot outlive their account: their foreign keys are not null.
    FOREACH relation IN ARRAY by_organization LOOP
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM public.%I WHERE organization = $1)', relation) INTO remains USING org;
        IF remains THEN RAISE EXCEPTION 'purge did not remove the complete scope: %', relation; END IF;
    END LOOP;
    -- A part without a submission could be anyone's.
    IF EXISTS (SELECT 1 FROM public.content_part p WHERE NOT EXISTS (SELECT 1 FROM public.submission s WHERE s.id = p.submission_id)) THEN
        RAISE EXCEPTION 'purge did not remove the complete scope: content_part';
    END IF;

    UPDATE fp_retained.mail_scope SET retired_at = clock_timestamp() WHERE organization = org AND scope_id = scope;
    UPDATE fp_retained.mail_purge_grant SET completed_at = clock_timestamp(), completed_by = session_user WHERE plan_hash = plan;
    RETURN 'fp.retained-purge.v1/deleted/' || plan;
END;
$$;
REVOKE ALL ON FUNCTION fp_retained.purge(text, text, text, text) FROM PUBLIC;
COMMIT;
