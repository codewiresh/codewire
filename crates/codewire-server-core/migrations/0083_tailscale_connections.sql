-- Organization Tailscale / Headscale connections and per-Sandbox attachment
-- state (#5741): zero-secret Sandbox OIDC Workload Identity Federation or
-- interactive browser sign-in, managed in userspace mode by the workspace
-- daemon.
--
-- A connection belongs to one organization and holds no secret: only public
-- federation metadata (provider, optional https control URL, public client_id,
-- canonical https audience registered in identity_audiences, ACL tag, optional
-- required identity group, and accept_routes default).
--
-- An environment with no row in platform_environment_tailscale does not run
-- tailscaled. A row records the desired tailnet attachment (from a stored
-- connection or an ad-hoc interactive sign-in) plus the live status reported
-- by the environment's bound Pod. Status changes emit `environment_changes`
-- notices so open Workspace pages update via SSE with no polling.
--
-- Compatible: the tables and trigger are new; older code ignores them.
-- Rollback drops both tables and the trigger function.

CREATE TABLE public.platform_tailscale_connections (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    org_id text NOT NULL,
    name text NOT NULL,
    provider text NOT NULL,
    control_url text,
    auth_mode text NOT NULL,
    client_id text,
    audience text,
    tag text,
    required_group text,
    accept_routes boolean DEFAULT true NOT NULL,
    created_by text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT platform_tailscale_connections_pkey PRIMARY KEY (id),
    CONSTRAINT platform_tailscale_connections_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT platform_tailscale_connections_created_by_fkey
        FOREIGN KEY (created_by) REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT platform_tailscale_connections_org_name_key UNIQUE (org_id, name),
    CONSTRAINT platform_tailscale_connections_name_check
        CHECK (name ~ '^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$'),
    CONSTRAINT platform_tailscale_connections_provider_check
        CHECK (provider = ANY (ARRAY['tailscale'::text, 'headscale'::text])),
    CONSTRAINT platform_tailscale_connections_control_url_check CHECK (
        (provider = 'tailscale' AND control_url IS NULL)
        OR (provider = 'headscale' AND control_url IS NOT NULL
            AND control_url LIKE 'https://%'
            AND char_length(control_url) <= 255)
    ),
    CONSTRAINT platform_tailscale_connections_auth_mode_check
        CHECK (auth_mode = ANY (ARRAY['oidc_wif'::text, 'interactive'::text])),
    CONSTRAINT platform_tailscale_connections_oidc_fields_check CHECK (
        (auth_mode = 'interactive'
            AND client_id IS NULL
            AND audience IS NULL
            AND tag IS NULL
            AND required_group IS NULL)
        OR (auth_mode = 'oidc_wif'
            AND client_id IS NOT NULL
            AND char_length(client_id) BETWEEN 1 AND 128
            AND audience IS NOT NULL
            AND audience LIKE 'https://%'
            AND char_length(audience) <= 255
            AND tag IS NOT NULL
            AND tag ~ '^tag:[a-zA-Z0-9._-]{1,64}$'
            AND (required_group IS NULL OR required_group ~ '^[a-z0-9][a-z0-9-]{0,62}$'))
    )
);

CREATE INDEX platform_tailscale_connections_org_id_idx
    ON public.platform_tailscale_connections USING btree (org_id);

CREATE TABLE public.platform_environment_tailscale (
    environment_id text NOT NULL,
    connection_id text,
    provider text NOT NULL,
    control_url text,
    auth_mode text NOT NULL,
    client_id text,
    audience text,
    tag text,
    accept_routes boolean DEFAULT true NOT NULL,
    desired_state text DEFAULT 'connected'::text NOT NULL,
    generation bigint DEFAULT 1 NOT NULL,
    status text DEFAULT 'starting'::text NOT NULL,
    tailnet_name text,
    tailscale_ip text,
    magic_dns text,
    auth_url text,
    transport text,
    error_code text,
    error_message text,
    status_pod_uid text,
    status_updated_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT platform_environment_tailscale_pkey PRIMARY KEY (environment_id),
    CONSTRAINT platform_environment_tailscale_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT platform_environment_tailscale_connection_id_fkey
        FOREIGN KEY (connection_id) REFERENCES public.platform_tailscale_connections(id) ON DELETE SET NULL,
    CONSTRAINT platform_environment_tailscale_provider_check
        CHECK (provider = ANY (ARRAY['tailscale'::text, 'headscale'::text])),
    CONSTRAINT platform_environment_tailscale_control_url_check CHECK (
        (provider = 'tailscale' AND control_url IS NULL)
        OR (provider = 'headscale' AND control_url IS NOT NULL
            AND control_url LIKE 'https://%'
            AND char_length(control_url) <= 255)
    ),
    CONSTRAINT platform_environment_tailscale_auth_mode_check
        CHECK (auth_mode = ANY (ARRAY['oidc_wif'::text, 'interactive'::text])),
    CONSTRAINT platform_environment_tailscale_oidc_fields_check CHECK (
        (auth_mode = 'interactive' AND client_id IS NULL AND audience IS NULL AND tag IS NULL)
        OR (auth_mode = 'oidc_wif'
            AND client_id IS NOT NULL
            AND char_length(client_id) BETWEEN 1 AND 128
            AND audience IS NOT NULL
            AND audience LIKE 'https://%'
            AND char_length(audience) <= 255
            AND tag IS NOT NULL
            AND tag ~ '^tag:[a-zA-Z0-9._-]{1,64}$')
    ),
    CONSTRAINT platform_environment_tailscale_desired_state_check
        CHECK (desired_state = ANY (ARRAY['connected'::text, 'disconnected'::text])),
    CONSTRAINT platform_environment_tailscale_generation_check
        CHECK (generation >= 1),
    CONSTRAINT platform_environment_tailscale_status_check
        CHECK (status = ANY (ARRAY[
            'disconnected'::text,
            'starting'::text,
            'connected'::text,
            'needs_login'::text,
            'needs_approval'::text,
            'error'::text
        ]))
);

CREATE INDEX platform_environment_tailscale_connection_id_idx
    ON public.platform_environment_tailscale USING btree (connection_id);

CREATE FUNCTION public.codewire_notify_environment_tailscale_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    env_id text;
    org text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        env_id := OLD.environment_id;
    ELSE
        env_id := NEW.environment_id;
    END IF;
    SELECT e.org_id INTO org FROM public.environments e WHERE e.id = env_id;
    IF org IS NOT NULL THEN
        PERFORM pg_catalog.pg_notify('environment_changes', org || ':' || env_id);
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.codewire_notify_environment_tailscale_change() FROM PUBLIC;

CREATE TRIGGER platform_environment_tailscale_live_changes_rows
    AFTER INSERT OR DELETE ON public.platform_environment_tailscale
    FOR EACH ROW EXECUTE FUNCTION public.codewire_notify_environment_tailscale_change();

CREATE TRIGGER platform_environment_tailscale_live_changes
    AFTER UPDATE OF connection_id, desired_state, status, tailnet_name, tailscale_ip,
        magic_dns, auth_url, transport, error_code, error_message
    ON public.platform_environment_tailscale
    FOR EACH ROW
    WHEN (OLD.connection_id IS DISTINCT FROM NEW.connection_id
          OR OLD.desired_state IS DISTINCT FROM NEW.desired_state
          OR OLD.status IS DISTINCT FROM NEW.status
          OR OLD.tailnet_name IS DISTINCT FROM NEW.tailnet_name
          OR OLD.tailscale_ip IS DISTINCT FROM NEW.tailscale_ip
          OR OLD.magic_dns IS DISTINCT FROM NEW.magic_dns
          OR OLD.auth_url IS DISTINCT FROM NEW.auth_url
          OR OLD.transport IS DISTINCT FROM NEW.transport
          OR OLD.error_code IS DISTINCT FROM NEW.error_code
          OR OLD.error_message IS DISTINCT FROM NEW.error_message)
    EXECUTE FUNCTION public.codewire_notify_environment_tailscale_change();
