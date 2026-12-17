-- Cross-node live migration Phase 2 Slice 2A (#8023):
-- 1. Record per-environment workspace storage layout ('filesystem' | 'block')
--    so pre-existing Filesystem Sandboxes remain readable while new standard
--    Sandboxes can run on raw Block PVCs.
-- 2. Track off-disk encrypted Cloudflare R2 RAM blobs (hibernate/checkpoint)
--    for single-object presigned lifecycle management and orphan-blob GC.
--
-- Compatible: purely additive column with default 'filesystem' and new table.
-- Rollback (once no row holds storage_layout = 'block' and checkpoint_ram_blobs is empty):
--   DROP TABLE public.checkpoint_ram_blobs;
--   ALTER TABLE ONLY public.environments DROP COLUMN storage_layout;

ALTER TABLE ONLY public.environments
    ADD COLUMN storage_layout text DEFAULT 'filesystem'::text NOT NULL
        CONSTRAINT environments_storage_layout_check
            CHECK (storage_layout = ANY (ARRAY['filesystem'::text, 'block'::text]));

CREATE TABLE public.checkpoint_ram_blobs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    org_id text NOT NULL,
    environment_id text NOT NULL,
    checkpoint_id uuid NOT NULL,
    operation_generation bigint NOT NULL,
    object_key text NOT NULL,
    wrapped_dek text NOT NULL,
    state text DEFAULT 'uploading'::text NOT NULL,
    ciphertext_bytes bigint,
    plaintext_bytes bigint,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT checkpoint_ram_blobs_pkey PRIMARY KEY (id),
    CONSTRAINT checkpoint_ram_blobs_object_key_key UNIQUE (object_key),
    CONSTRAINT checkpoint_ram_blobs_env_ckpt_gen_key UNIQUE (environment_id, checkpoint_id, operation_generation),
    CONSTRAINT checkpoint_ram_blobs_operation_generation_check CHECK (operation_generation >= 1),
    CONSTRAINT checkpoint_ram_blobs_state_check CHECK (state = ANY (ARRAY['uploading'::text, 'ready'::text, 'deleting'::text])),
    CONSTRAINT checkpoint_ram_blobs_ciphertext_bytes_check CHECK (ciphertext_bytes IS NULL OR ciphertext_bytes >= 0),
    CONSTRAINT checkpoint_ram_blobs_plaintext_bytes_check CHECK (plaintext_bytes IS NULL OR plaintext_bytes >= 0)
);

CREATE INDEX checkpoint_ram_blobs_org_env_idx
    ON public.checkpoint_ram_blobs USING btree (org_id, environment_id);

CREATE INDEX checkpoint_ram_blobs_gc_idx
    ON public.checkpoint_ram_blobs USING btree (state, expires_at);
