-- Store declared expected_size_bytes on artifact_versions so organization
-- artifact quota reservations account for in-flight uploads.
--
-- Compatible: additive column (DEFAULT 0 NOT NULL) with a non-negative CHECK
-- constraint; backfills existing rows to size_bytes so committed rows reflect
-- their actual byte length. Older binaries ignore the column.
--
-- Rollback:
--   ALTER TABLE ONLY public.artifact_versions
--       DROP COLUMN expected_size_bytes;

ALTER TABLE ONLY public.artifact_versions
    ADD COLUMN expected_size_bytes bigint DEFAULT 0 NOT NULL;

ALTER TABLE ONLY public.artifact_versions
    ADD CONSTRAINT artifact_versions_expected_size_nonneg
        CHECK (expected_size_bytes >= 0) NOT VALID;

ALTER TABLE ONLY public.artifact_versions
    VALIDATE CONSTRAINT artifact_versions_expected_size_nonneg;

UPDATE public.artifact_versions
SET expected_size_bytes = size_bytes
WHERE expected_size_bytes = 0 AND size_bytes > 0;
