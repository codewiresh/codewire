-- Record the source workspace storage layout ('filesystem' | 'block') on
-- hosted_snapshots (#8023) so restoring a hosted snapshot preserves the exact
-- PVC volumeMode and StorageClass of the captured VolumeSnapshot even across
-- Filesystem <-> Block cluster transitions.
--
-- Compatible: purely additive column with default 'filesystem'.
-- Rollback (once no row holds storage_layout = 'block'):
--   ALTER TABLE ONLY public.hosted_snapshots DROP COLUMN storage_layout;

ALTER TABLE ONLY public.hosted_snapshots
    ADD COLUMN storage_layout text DEFAULT 'filesystem'::text NOT NULL
        CONSTRAINT hosted_snapshots_storage_layout_check
            CHECK (storage_layout = ANY (ARRAY['filesystem'::text, 'block'::text]));
