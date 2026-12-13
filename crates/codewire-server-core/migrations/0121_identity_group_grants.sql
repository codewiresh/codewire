-- Time-bounded (JIT) per-sandbox identity group grants (#7467;
-- docs/dev/SANDBOX-IDENTITY.md, "Groups").
--
-- Permanent groups stay in `environment_identity_groups.groups`, and
-- `environment_identity_groups.version` remains the single monotonically
-- increasing grant version for each Sandbox (bumped on every permanent or
-- time-bounded grant, update, or early revocation).
--
-- Time-bounded grants live here with a required `expires_at`. Minting reads
-- both tables, excludes any grant with `expires_at <= now()`, and clamps token
-- `exp` so a minted token never outlives an included expiring grant.
--
-- Compatible: additive table and index only; older code reads only
-- `environment_identity_groups` (permanent groups), so a forward-only code
-- rollback fails closed by not minting temporary JIT grants.
-- Rollback:
--   DROP INDEX public.audit_logs_identity_org_timestamp_idx;
--   DROP TABLE public.environment_identity_group_grants;

CREATE TABLE public.environment_identity_group_grants (
    environment_id text NOT NULL,
    group_name text NOT NULL,
    granted_by text NOT NULL,
    granted_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT environment_identity_group_grants_pkey PRIMARY KEY (environment_id, group_name),
    CONSTRAINT environment_identity_group_grants_environment_fkey
        FOREIGN KEY (environment_id) REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT environment_identity_group_grants_expires_after_grant
        CHECK (expires_at > granted_at)
);

CREATE INDEX environment_identity_group_grants_expires_at_idx
    ON public.environment_identity_group_grants (expires_at);

CREATE INDEX audit_logs_identity_org_timestamp_idx
    ON public.audit_logs ((metadata->>'org_id'), "timestamp" DESC)
    WHERE action LIKE 'identity.%' OR action = 'environment.access.granted';
