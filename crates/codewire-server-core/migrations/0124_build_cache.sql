-- Codewire Cache Slice 1 control-plane tables (#5935;
-- docs/dev/BUILD-CACHE.md): per-organization cache enablement/policy version
-- and external CI OIDC trust-scope rules.
--
-- Compatible: additive tables and indexes only; older code ignores these
-- tables, so a forward-only code rollback fails closed with cache disabled.
-- Rollback:
--   DROP INDEX public.cache_oidc_rules_org_issuer_idx;
--   DROP INDEX public.cache_oidc_rules_org_priority_idx;
--   DROP TABLE public.cache_oidc_rules;
--   DROP TABLE public.cache_org_configs;

CREATE TABLE public.cache_org_configs (
    org_id text NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    quota_bytes bigint DEFAULT 26843545600 NOT NULL,
    protected_reserve_pct integer DEFAULT 50 NOT NULL,
    default_ttl_days integer DEFAULT 14 NOT NULL,
    policy_version bigint DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cache_org_configs_pkey PRIMARY KEY (org_id),
    CONSTRAINT cache_org_configs_org_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT cache_org_configs_quota_nonneg
        CHECK (quota_bytes >= 0),
    CONSTRAINT cache_org_configs_protected_reserve_range
        CHECK (protected_reserve_pct >= 0 AND protected_reserve_pct <= 100),
    CONSTRAINT cache_org_configs_ttl_range
        CHECK (default_ttl_days >= 1 AND default_ttl_days <= 365),
    CONSTRAINT cache_org_configs_policy_version_pos
        CHECK (policy_version >= 1)
);

CREATE TABLE public.cache_oidc_rules (
    id text NOT NULL,
    org_id text NOT NULL,
    priority integer DEFAULT 100 NOT NULL,
    name text NOT NULL,
    issuer text NOT NULL,
    match_claims jsonb DEFAULT '{}'::jsonb NOT NULL,
    read_scopes text[] DEFAULT ARRAY[]::text[] NOT NULL,
    write_scope_template text,
    allowed_protocols text[] DEFAULT ARRAY['webdav', 'cas']::text[] NOT NULL,
    max_ttl_secs integer DEFAULT 1800 NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cache_oidc_rules_pkey PRIMARY KEY (id),
    CONSTRAINT cache_oidc_rules_org_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT cache_oidc_rules_org_name_key
        UNIQUE (org_id, name),
    CONSTRAINT cache_oidc_rules_priority_nonneg
        CHECK (priority >= 0),
    CONSTRAINT cache_oidc_rules_name_nonempty
        CHECK (btrim(name) <> '' AND char_length(name) <= 128),
    CONSTRAINT cache_oidc_rules_issuer_https
        CHECK (issuer ~ '^https://'),
    CONSTRAINT cache_oidc_rules_match_claims_object
        CHECK (jsonb_typeof(match_claims) = 'object'),
    CONSTRAINT cache_oidc_rules_protocols_nonempty
        CHECK (cardinality(allowed_protocols) >= 1),
    CONSTRAINT cache_oidc_rules_max_ttl_range
        CHECK (max_ttl_secs >= 60 AND max_ttl_secs <= 3600)
);

CREATE INDEX cache_oidc_rules_org_priority_idx
    ON public.cache_oidc_rules (org_id, priority, id);

CREATE INDEX cache_oidc_rules_org_issuer_idx
    ON public.cache_oidc_rules (org_id, issuer);
