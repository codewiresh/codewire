-- Per-organization rate limit overrides. A platform admin's per-organization
-- count for an org-scoped named limit (sandbox_create, sandbox_create_hourly,
-- sandbox_start, snapshot_create). A missing row means the organization's
-- plan/tier default; only counts are stored, windows stay in code.
-- An override is deleted with its organization. updated_by names the admin,
-- like an audit row's actor.
CREATE TABLE public.org_rate_limit_overrides (
    org_id text NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    name text NOT NULL,
    max_requests integer NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamp without time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, name),
    CONSTRAINT org_rate_limit_overrides_name_check CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    CONSTRAINT org_rate_limit_overrides_max_requests_check CHECK (max_requests >= 0)
);
