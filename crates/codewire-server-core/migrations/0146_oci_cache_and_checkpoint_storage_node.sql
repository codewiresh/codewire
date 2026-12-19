-- Record the LINSTOR storage node hosting each OCI image cache VolumeSnapshot
-- and VM checkpoint VolumeSnapshot (For #7979) so cold restores and seeded
-- warm-pool slots pin both the PVC and Pod to the snapshot's actual local
-- storage node instead of falling back to an unpinned pre-bind node pick.
--
-- Compatible: purely additive nullable columns. Older binaries select explicit
-- columns and ignore the new columns.
-- Rollback (once no running writer populates storage_node / refresh_storage_node):
--   ALTER TABLE ONLY public.oci_image_cache_entries
--       DROP COLUMN IF EXISTS refresh_storage_node,
--       DROP COLUMN IF EXISTS storage_node;
--   ALTER TABLE ONLY public.environment_checkpoints
--       DROP COLUMN IF EXISTS storage_node;

ALTER TABLE ONLY public.oci_image_cache_entries
    ADD COLUMN storage_node text
        CONSTRAINT oci_image_cache_entries_storage_node_check
            CHECK (storage_node IS NULL OR length(btrim(storage_node)) > 0),
    ADD COLUMN refresh_storage_node text
        CONSTRAINT oci_image_cache_entries_refresh_storage_node_check
            CHECK (refresh_storage_node IS NULL OR length(btrim(refresh_storage_node)) > 0);

ALTER TABLE ONLY public.environment_checkpoints
    ADD COLUMN storage_node text
        CONSTRAINT environment_checkpoints_storage_node_check
            CHECK (storage_node IS NULL OR length(btrim(storage_node)) > 0);
