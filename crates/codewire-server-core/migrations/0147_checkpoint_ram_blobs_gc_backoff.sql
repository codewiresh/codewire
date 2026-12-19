-- Track per-blob orphan GC retry backoff on checkpoint_ram_blobs (#7979) so a
-- persistent R2 delete error on one blob does not head-of-line stall sweeping
-- subsequent orphan RAM blobs.
--
-- Compatible: purely additive columns with defaults (0 and NULL).
-- Rollback:
--   ALTER TABLE ONLY public.checkpoint_ram_blobs
--       DROP COLUMN gc_next_attempt_at,
--       DROP COLUMN gc_attempts;

ALTER TABLE ONLY public.checkpoint_ram_blobs
    ADD COLUMN gc_attempts integer DEFAULT 0 NOT NULL
        CONSTRAINT checkpoint_ram_blobs_gc_attempts_check
            CHECK (gc_attempts >= 0),
    ADD COLUMN gc_next_attempt_at timestamp with time zone;
