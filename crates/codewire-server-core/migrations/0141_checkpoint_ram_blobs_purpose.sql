-- Track RAM blob purpose ('hibernate' | 'checkpoint' | 'snapshot') on
-- checkpoint_ram_blobs (#7979) so plain stop / cold-start cleanup only
-- discards hibernate blobs and never wipes saved user checkpoint or hosted
-- snapshot RAM blobs.
--
-- Compatible: purely additive column with default 'hibernate'.
-- Rollback (once no row holds purpose <> 'hibernate'):
--   ALTER TABLE ONLY public.checkpoint_ram_blobs DROP COLUMN purpose;

ALTER TABLE ONLY public.checkpoint_ram_blobs
    ADD COLUMN purpose text DEFAULT 'hibernate'::text NOT NULL
        CONSTRAINT checkpoint_ram_blobs_purpose_check
            CHECK (purpose = ANY (ARRAY['hibernate'::text, 'checkpoint'::text, 'snapshot'::text]));
