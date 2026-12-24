-- Persist compute host `node_name` on `warm_pool_slots` and
-- `sandbox_environment_backend` so warm-pool claims and blank-PVC leases can
-- spread an organization's active sandboxes across compute hosts (#8536).
--
-- Compatible: purely additive columns and partial index. Older binaries ignore
-- the new columns (`warm_pool_slots.node_name` defaults to `''` and
-- `sandbox_environment_backend.node_name` is nullable).
-- Rollback is forward only (docs/dev/DATABASE-MIGRATIONS.md); the schema
-- objects added here can be removed cleanly if no org-spread reader relies on
-- them:
--   DROP INDEX IF EXISTS public.idx_sandbox_environment_backend_node_name;
--   ALTER TABLE public.sandbox_environment_backend DROP COLUMN IF EXISTS node_name;
--   ALTER TABLE public.warm_pool_slots DROP COLUMN IF EXISTS node_name;

ALTER TABLE public.warm_pool_slots
    ADD COLUMN node_name text NOT NULL DEFAULT '';

ALTER TABLE public.sandbox_environment_backend
    ADD COLUMN node_name text;

CREATE INDEX idx_sandbox_environment_backend_node_name
    ON public.sandbox_environment_backend (node_name, environment_id)
    WHERE node_name IS NOT NULL AND length(btrim(node_name)) > 0;
