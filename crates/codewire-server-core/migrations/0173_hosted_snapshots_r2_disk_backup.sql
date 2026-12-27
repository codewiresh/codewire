-- Track R2-backed portable disk snapshot backup state and metadata on
-- hosted_snapshots (#8109) so Metal V2 disk snapshots retain fast local XFS
-- reflink restores on the originating node while hydrating from encrypted R2
-- onto any healthy Metal V2 node when the originating node is full, cordoned,
-- or down.
--
-- Compatible: purely additive columns with defaults ('none' and NULL) plus a
-- partial index for reconciling failed/pending R2 disk uploads.
-- Rollback:
--   DROP INDEX IF EXISTS public.hosted_snapshots_r2_disk_pending_idx;
--   ALTER TABLE ONLY public.hosted_snapshots
--       DROP COLUMN r2_disk_uploaded_at,
--       DROP COLUMN r2_disk_plaintext_bytes,
--       DROP COLUMN r2_disk_ciphertext_bytes,
--       DROP COLUMN r2_disk_sha256,
--       DROP COLUMN r2_disk_wrapped_dek,
--       DROP COLUMN r2_disk_object_key,
--       DROP COLUMN r2_disk_status;

ALTER TABLE ONLY public.hosted_snapshots
    ADD COLUMN r2_disk_status text DEFAULT 'none'::text NOT NULL
        CONSTRAINT hosted_snapshots_r2_disk_status_check
            CHECK (r2_disk_status = ANY (ARRAY['none'::text, 'uploading'::text, 'ready'::text, 'failed'::text])),
    ADD COLUMN r2_disk_object_key text,
    ADD COLUMN r2_disk_wrapped_dek text,
    ADD COLUMN r2_disk_sha256 text
        CONSTRAINT hosted_snapshots_r2_disk_sha256_check
            CHECK (r2_disk_sha256 IS NULL OR r2_disk_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN r2_disk_ciphertext_bytes bigint
        CONSTRAINT hosted_snapshots_r2_disk_ciphertext_bytes_check
            CHECK (r2_disk_ciphertext_bytes IS NULL OR r2_disk_ciphertext_bytes >= 0),
    ADD COLUMN r2_disk_plaintext_bytes bigint
        CONSTRAINT hosted_snapshots_r2_disk_plaintext_bytes_check
            CHECK (r2_disk_plaintext_bytes IS NULL OR r2_disk_plaintext_bytes >= 0),
    ADD COLUMN r2_disk_uploaded_at timestamp with time zone;

CREATE INDEX hosted_snapshots_r2_disk_pending_idx
    ON public.hosted_snapshots USING btree (updated_at)
    WHERE (state = 'ready'::text AND r2_disk_status = ANY (ARRAY['uploading'::text, 'failed'::text]));
