-- Per-sandbox opt-in shared build cache scope ('user' | 'shared' | 'shared/<slug>').
-- NULL preserves default isolated per-sandbox write scope ('sandbox/<sandbox_id>').
-- Protected scopes ('main', 'release'), explicit 'user/<other>', and traversal are
-- forbidden at the schema boundary as well as in API and OIDC exchange validation.
--
-- Compatible: purely additive nullable column with default NULL.
-- Rollback:
--   ALTER TABLE ONLY public.environments DROP COLUMN cache_scope;

ALTER TABLE ONLY public.environments
    ADD COLUMN cache_scope text NULL
        CONSTRAINT environments_cache_scope_check
            CHECK (
                cache_scope IS NULL
                OR cache_scope = 'user'::text
                OR cache_scope = 'shared'::text
                OR cache_scope ~ '^shared/[a-z0-9][a-z0-9-]{0,56}$'::text
            );
