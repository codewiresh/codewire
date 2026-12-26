-- Per-organization opt-in gate for nested KVM on hosted Metal V2 sandboxes.
--
-- Compatible: additive column (DEFAULT false) only; older code ignores it and
-- fails closed with nested KVM disabled.
-- Rollback:
--   ALTER TABLE public.organizations DROP COLUMN nested_kvm_enabled;

ALTER TABLE public.organizations
    ADD COLUMN nested_kvm_enabled boolean DEFAULT false NOT NULL;
