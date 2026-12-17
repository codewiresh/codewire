-- Per-Mesh automatic virtual Rex server control-plane schema:
-- per-organization opt-in gate and per-Mesh Rex/tailnet & default VM settings.
--
-- Compatible: additive column (DEFAULT false) and additive table/indexes only;
-- older code ignores them and fails closed with Rex Hub disabled.
-- Rollback:
--   DROP INDEX public.mesh_rex_configs_tailscale_conn_idx;
--   DROP INDEX public.mesh_rex_configs_org_enabled_idx;
--   DROP TABLE public.mesh_rex_configs;
--   ALTER TABLE public.organizations DROP COLUMN rex_hub_enabled;

ALTER TABLE public.organizations
    ADD COLUMN rex_hub_enabled boolean DEFAULT false NOT NULL;

CREATE TABLE public.mesh_rex_configs (
    org_id text NOT NULL,
    network_id text NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    tailscale_connection_id text,
    tailnet_hostname text DEFAULT '' NOT NULL,
    allow_tailnet_members boolean DEFAULT false NOT NULL,
    default_preset_id text,
    default_credential_profile_id text,
    default_visibility text DEFAULT 'private' NOT NULL,
    updated_by_user_id text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT mesh_rex_configs_pkey PRIMARY KEY (org_id, network_id),
    CONSTRAINT mesh_rex_configs_org_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT mesh_rex_configs_tailscale_conn_fkey
        FOREIGN KEY (tailscale_connection_id)
        REFERENCES public.platform_tailscale_connections(id) ON DELETE SET NULL,
    CONSTRAINT mesh_rex_configs_default_preset_fkey
        FOREIGN KEY (default_preset_id)
        REFERENCES public.environment_presets(id) ON DELETE SET NULL,
    CONSTRAINT mesh_rex_configs_default_profile_fkey
        FOREIGN KEY (default_credential_profile_id)
        REFERENCES public.platform_access_profiles(id) ON DELETE SET NULL,
    CONSTRAINT mesh_rex_configs_updated_by_fkey
        FOREIGN KEY (updated_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT mesh_rex_configs_visibility_check
        CHECK (default_visibility IN ('private', 'organization'))
);

CREATE INDEX mesh_rex_configs_org_enabled_idx
    ON public.mesh_rex_configs (org_id)
    WHERE enabled = true;

CREATE INDEX mesh_rex_configs_tailscale_conn_idx
    ON public.mesh_rex_configs (tailscale_connection_id)
    WHERE tailscale_connection_id IS NOT NULL;
