-- Secret project environments (#6314; docs/dev/SECRETS-AND-CREDENTIALS.md,
-- "Project environments"). A secret project holds optional, user-created
-- environments (none by default; existing projects keep none). An
-- environment's secrets live under `/projects/<org_id>/<project_id>/environments/<env_id>`
-- in `tenant_secrets` and override project keys of the same name when selected.
--
-- The three SECURITY DEFINER projection/authority functions keep their exact
-- SQL signatures via CREATE OR REPLACE FUNCTION so existing EXECUTE grants for
-- `codewire_credential_broker` stay intact without separate role-grant changes.
-- When a Sandbox selects a project environment, `codewire_platform_projection_metadata`
-- encodes `project_reference` as `platform:id:<project_id>/platform:id:<env_id>`
-- (97 chars <= 129), which older credential-service pods fail closed on, and the
-- two lock functions accept `<project_id>/<env_id>` in their project parameter.
--
-- Rollback: remove `/projects/%/environments/%` rows from `tenant_secrets` and
-- clear `project_spec->'secrets'-'environment'` on any Sandbox selecting one,
-- restore the three functions and `tenant_secrets_path_scope_check` to their
-- 0073 definitions, drop `public.secret_project_environments`, and drop
-- `secret_projects_id_org_id_key`.

ALTER TABLE ONLY public.secret_projects
    ADD CONSTRAINT secret_projects_id_org_id_key UNIQUE (id, org_id);

CREATE TABLE public.secret_project_environments (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    secret_project_id text NOT NULL,
    org_id text NOT NULL,
    name text NOT NULL,
    created_at timestamp without time zone DEFAULT now() NOT NULL,
    updated_at timestamp without time zone DEFAULT now() NOT NULL,
    CONSTRAINT secret_project_environments_pkey PRIMARY KEY (id),
    CONSTRAINT secret_project_environments_project_org_fkey
        FOREIGN KEY (secret_project_id, org_id)
        REFERENCES public.secret_projects (id, org_id)
        ON DELETE CASCADE,
    CONSTRAINT secret_project_environments_name_check
        CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'::text)
);

CREATE UNIQUE INDEX secret_project_environments_project_name_lower_key
    ON public.secret_project_environments USING btree (secret_project_id, lower(name));

CREATE INDEX idx_secret_project_environments_org_project
    ON public.secret_project_environments USING btree (org_id, secret_project_id);

REVOKE ALL ON TABLE public.secret_project_environments FROM PUBLIC;

ALTER TABLE public.tenant_secrets
    DROP CONSTRAINT tenant_secrets_path_scope_check,
    ADD CONSTRAINT tenant_secrets_path_scope_check CHECK (
        (
            (scope = 'org'::text)
            AND (
                (path = ('/org-secrets/'::text || scope_id))
                OR (path ~ (('^/projects/'::text || scope_id) || '/[A-Za-z0-9_-]{1,255}(/environments/[A-Za-z0-9_-]{1,255})?$'::text))
            )
        )
        OR (
            (scope = 'user'::text)
            AND (path = ('/users/'::text || scope_id))
        )
    );

CREATE OR REPLACE FUNCTION public.codewire_platform_projection_metadata(environment_id text)
    RETURNS TABLE(
        organization_selected boolean,
        user_placement text,
        project_reference text,
        credential_reference text,
        ordinary_keys text[],
        selection_valid boolean
    )
    LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
    SELECT
        CASE WHEN jsonb_typeof(s->'organization') = 'boolean'
             THEN (s->>'organization')::boolean ELSE false END,
        CASE WHEN jsonb_typeof(s->'user') = 'string' THEN left(s->>'user', 129) END,
        CASE
            WHEN jsonb_typeof(s->'project') = 'string'
                 AND jsonb_typeof(s->'environment') = 'string'
                 THEN left((s->>'project') || '/' || (s->>'environment'), 129)
            WHEN jsonb_typeof(s->'project') = 'string'
                 THEN left(s->>'project', 129)
        END,
        CASE WHEN jsonb_typeof(c->'profile') = 'string' THEN left(c->>'profile', 129) END,
        ARRAY(SELECT left(k, 256) FROM jsonb_object_keys(
            CASE WHEN jsonb_typeof(e.project_spec->'environment') = 'object'
                 THEN e.project_spec->'environment' ELSE '{}'::jsonb END
        ) AS keys(k) ORDER BY k LIMIT 257),
        coalesce(
            jsonb_typeof(e.project_spec) = 'object'
            AND NOT e.project_spec ? 'access'
            AND (e.project_spec->'secrets' IS NULL OR e.project_spec->'secrets' = 'null'::jsonb
                 OR (jsonb_typeof(s) = 'object'
                     AND s - ARRAY['organization','user','project','environment'] = '{}'::jsonb))
            AND (s->'organization' IS NULL OR jsonb_typeof(s->'organization') = 'boolean')
            AND (s->'user' IS NULL OR s->'user' = 'null'::jsonb OR s->'user' = '"platform"'::jsonb)
            AND (s->'project' IS NULL OR s->'project' = 'null'::jsonb OR jsonb_typeof(s->'project') = 'string')
            AND (s->'project' IS NULL OR s->'project' = 'null'::jsonb OR EXISTS (
                SELECT 1 FROM public.secret_projects AS p
                WHERE p.org_id = e.org_id AND 'platform:id:' || p.id = s->>'project'))
            AND (s->'environment' IS NULL OR s->'environment' = 'null'::jsonb
                 OR (jsonb_typeof(s->'environment') = 'string'
                     AND jsonb_typeof(s->'project') = 'string'
                     AND EXISTS (
                         SELECT 1 FROM public.secret_project_environments AS pe
                         JOIN public.secret_projects AS p
                           ON p.id = pe.secret_project_id AND p.org_id = pe.org_id
                         WHERE p.org_id = e.org_id
                           AND 'platform:id:' || p.id = s->>'project'
                           AND 'platform:id:' || pe.id = s->>'environment')))
            AND (e.project_spec->'credentials' IS NULL OR e.project_spec->'credentials' = 'null'::jsonb
                 OR (jsonb_typeof(c) = 'object' AND c - ARRAY['profile'] = '{}'::jsonb
                     AND jsonb_typeof(c->'profile') = 'string'))
            AND (e.project_spec->'environment' IS NULL OR jsonb_typeof(e.project_spec->'environment') = 'object'),
            false)
    FROM public.environments AS e
    CROSS JOIN LATERAL (SELECT e.project_spec->'secrets' AS s, e.project_spec->'credentials' AS c) AS selectors
    WHERE e.id = $1;
$_$;

CREATE OR REPLACE FUNCTION public.codewire_platform_lock_projection_authority(
    environment_id text,
    creator_id text,
    organization_id text,
    project_id text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    selected record;
    parts text[];
BEGIN
    -- Lock order is shared by capture and final release: user, organization,
    -- membership, environment, selected project, selected project environment,
    -- then per-tenant scope locks.
    -- SHARE (not KEY SHARE) fences non-key revocation/state changes.
    PERFORM u.id FROM public.users AS u WHERE u.id = $2 FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM o.id FROM public.organizations AS o
        WHERE o.id = $3 AND o.deletion_state = 'active' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM m.id FROM public.org_members AS m
        WHERE m.org_id = $3 AND m.user_id = $2 AND m.role <> '' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM e.id FROM public.environments AS e
        WHERE e.id = $1 AND e.created_by = $2 AND e.org_id = $3
          AND e.type = 'sandbox' AND e.state = 'running' AND e.desired_state = 'started'
          AND e.deletion_requested_at IS NULL AND e.environment_operation_generation > 0
        FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT * INTO selected FROM public.codewire_platform_projection_metadata($1);
    IF NOT FOUND OR NOT selected.selection_valid THEN RETURN false; END IF;
    PERFORM s.environment_id FROM public.sandbox_environment_backend AS s
        WHERE s.environment_id = $1 FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM b.environment_id FROM public.platform_environment_access_bindings AS b
        WHERE b.environment_id = $1 FOR SHARE;
    PERFORM p.id FROM public.platform_access_profiles AS p
        JOIN public.platform_environment_access_bindings AS b ON b.profile_id = p.id
        WHERE b.environment_id = $1 FOR SHARE OF p;
    IF $4 IS NULL THEN
        IF selected.project_reference IS NOT NULL THEN RETURN false; END IF;
    ELSIF strpos($4, '/') > 0 THEN
        parts := string_to_array($4, '/');
        IF array_length(parts, 1) IS DISTINCT FROM 2 OR parts[1] = '' OR parts[2] = '' THEN
            RETURN false;
        END IF;
        IF selected.project_reference IS DISTINCT FROM
            ('platform:id:' || parts[1] || '/platform:id:' || parts[2])
        THEN
            RETURN false;
        END IF;
        PERFORM p.id FROM public.secret_projects AS p
            WHERE p.id = parts[1] AND p.org_id = $3 FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
        PERFORM pe.id FROM public.secret_project_environments AS pe
            WHERE pe.id = parts[2] AND pe.secret_project_id = parts[1] AND pe.org_id = $3
            FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
    ELSE
        IF selected.project_reference IS DISTINCT FROM 'platform:id:' || $4 THEN RETURN false; END IF;
        PERFORM p.id FROM public.secret_projects AS p WHERE p.id = $4 AND p.org_id = $3 FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    RETURN true;
END;
$_$;

CREATE OR REPLACE FUNCTION public.codewire_platform_lock_owner_source_authority(
    user_id text,
    organization_id text,
    project_id text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    parts text[];
BEGIN
    -- SHARE also fences non-key changes to membership and deletion state.
    -- Preserve the owner-first order after the original OAuth authority fence.
    PERFORM u.id FROM public.users AS u WHERE u.id = $1 FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;

    PERFORM o.id FROM public.organizations AS o
        WHERE o.id = $2 AND o.deletion_state = 'active' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;

    PERFORM m.id FROM public.org_members AS m
        WHERE m.org_id = $2 AND m.user_id = $1 AND m.role <> '' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;

    -- NULL means no selected project, never a wildcard project selection.
    IF $3 IS NOT NULL THEN
        IF strpos($3, '/') > 0 THEN
            parts := string_to_array($3, '/');
            IF array_length(parts, 1) IS DISTINCT FROM 2 OR parts[1] = '' OR parts[2] = '' THEN
                RETURN false;
            END IF;
            PERFORM p.id FROM public.secret_projects AS p
                WHERE p.id = parts[1] AND p.org_id = $2 FOR SHARE;
            IF NOT FOUND THEN RETURN false; END IF;
            PERFORM pe.id FROM public.secret_project_environments AS pe
                WHERE pe.id = parts[2] AND pe.secret_project_id = parts[1] AND pe.org_id = $2
                FOR SHARE;
            IF NOT FOUND THEN RETURN false; END IF;
        ELSE
            PERFORM p.id FROM public.secret_projects AS p
                WHERE p.id = $3 AND p.org_id = $2 FOR SHARE;
            IF NOT FOUND THEN RETURN false; END IF;
        END IF;
    END IF;
    RETURN true;
END;
$_$;
