-- Widen `public.orchestration_jobs.kind` for D3B Phase 4 remaining actions
-- (resize, retry_setup, restart_sources, organization/account deletion and
-- cross-service billing teardown jobs; For #8840).
--
-- Compatible: purely widens the CHECK constraint on `public.orchestration_jobs.kind`.
-- Existing rows and older binaries continue to work unchanged.
--
-- Rollback:
--   DELETE FROM public.orchestration_jobs
--    WHERE kind IN (
--        'environment_resize',
--        'retry_setup',
--        'restart_sources',
--        'organization_deletion',
--        'account_deletion',
--        'org_billing_teardown',
--        'account_stripe_cleanup',
--        'account_deleted_mail'
--    );
--   ALTER TABLE public.orchestration_jobs
--       DROP CONSTRAINT orchestration_jobs_kind_check,
--       ADD CONSTRAINT orchestration_jobs_kind_check
--           CHECK (kind = ANY (ARRAY[
--               'snapshot_capture'::text,
--               'snapshot_delete'::text,
--               'checkpoint_capture'::text,
--               'checkpoint_delete'::text,
--               'fork_capture'::text,
--               'fork_delete'::text,
--               'checkpoint_restore'::text,
--               'live_migration'::text,
--               'r2_hibernate'::text,
--               'r2_uffd_wake'::text,
--               'cold_oci_pull'::text,
--               'node_drain'::text,
--               'destroy_gc'::text,
--               'sev_snp_boot'::text
--           ]));

ALTER TABLE public.orchestration_jobs
    DROP CONSTRAINT orchestration_jobs_kind_check,
    ADD CONSTRAINT orchestration_jobs_kind_check
        CHECK (kind = ANY (ARRAY[
            'snapshot_capture'::text,
            'snapshot_delete'::text,
            'checkpoint_capture'::text,
            'checkpoint_delete'::text,
            'fork_capture'::text,
            'fork_delete'::text,
            'checkpoint_restore'::text,
            'live_migration'::text,
            'r2_hibernate'::text,
            'r2_uffd_wake'::text,
            'cold_oci_pull'::text,
            'node_drain'::text,
            'destroy_gc'::text,
            'sev_snp_boot'::text,
            'environment_resize'::text,
            'retry_setup'::text,
            'restart_sources'::text,
            'organization_deletion'::text,
            'account_deletion'::text,
            'org_billing_teardown'::text,
            'account_stripe_cleanup'::text,
            'account_deleted_mail'::text
        ]));
