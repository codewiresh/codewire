-- Per-organization opt-in gate for the Agent Mesh Inbox & Orbit view (/{slug}/messages/).
--
-- Compatible: additive column (DEFAULT false) only; older code ignores it and
-- fails closed with Mesh Inbox disabled.
-- Rollback:
--   ALTER TABLE public.organizations DROP COLUMN mesh_inbox_enabled;

ALTER TABLE public.organizations
    ADD COLUMN mesh_inbox_enabled boolean DEFAULT false NOT NULL;
