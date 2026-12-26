-- Independent persistent block volumes and single-writer (RWO) attachment locks.
--
-- 1. public.volumes: organization-scoped persistent volumes backed on Metal V2
--    by XFS FICLONE sparse raw files or dm-thin LVs. Includes
--    credit_drawn_through so volume storage billing aligns with hosted_snapshots.
-- 2. public.volume_attachments: authoritative single-writer attachment lease
--    per volume (partial unique index prevents two live or detaching sandboxes
--    from concurrently mounting one ext4 block device).
--
-- Compatible: purely additive new tables and indexes; no existing table is
-- altered and older binaries ignore these tables.
--
-- Rollback:
--   DROP TABLE IF EXISTS public.volume_attachments;
--   DROP TABLE IF EXISTS public.volumes;

CREATE TABLE public.volumes (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    org_id text NOT NULL,
    created_by text NOT NULL,
    name text NOT NULL,
    size_gib integer NOT NULL,
    region text NOT NULL,
    isolation_tier text DEFAULT 'standard'::text NOT NULL,
    state text DEFAULT 'available'::text NOT NULL,
    home_node text,
    source_volume_id text,
    attachment_epoch bigint DEFAULT 0 NOT NULL,
    last_attached_at timestamp with time zone,
    credit_drawn_through timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT volumes_pkey PRIMARY KEY (id),
    CONSTRAINT volumes_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id),
    CONSTRAINT volumes_source_volume_id_fkey
        FOREIGN KEY (source_volume_id) REFERENCES public.volumes(id),
    CONSTRAINT volumes_name_check
        CHECK (char_length(name) BETWEEN 1 AND 128),
    CONSTRAINT volumes_size_gib_check
        CHECK (size_gib BETWEEN 1 AND 500),
    CONSTRAINT volumes_isolation_tier_check
        CHECK (isolation_tier = ANY (ARRAY['standard'::text, 'confidential'::text])),
    CONSTRAINT volumes_state_check
        CHECK (state = ANY (ARRAY[
            'available'::text,
            'attached'::text,
            'detaching'::text,
            'deleting'::text,
            'error'::text
        ]))
);

CREATE UNIQUE INDEX volumes_org_name_active_uidx
    ON public.volumes USING btree (org_id, name)
    WHERE deleted_at IS NULL;

CREATE INDEX volumes_org_active_idx
    ON public.volumes USING btree (org_id, created_at DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX volumes_credit_due_idx
    ON public.volumes USING btree (org_id)
    WHERE deleted_at IS NULL AND state <> 'deleting'::text;

CREATE TABLE public.volume_attachments (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    volume_id text NOT NULL,
    environment_id text NOT NULL,
    mount_path text NOT NULL,
    read_only boolean DEFAULT false NOT NULL,
    serial text NOT NULL,
    node_name text,
    attachment_epoch bigint NOT NULL,
    state text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    detached_at timestamp with time zone,
    CONSTRAINT volume_attachments_pkey PRIMARY KEY (id),
    CONSTRAINT volume_attachments_volume_id_fkey
        FOREIGN KEY (volume_id) REFERENCES public.volumes(id),
    CONSTRAINT volume_attachments_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT volume_attachments_serial_check
        CHECK (serial = ANY (ARRAY['CWVOL0'::text, 'CWVOL1'::text, 'CWVOL2'::text, 'CWVOL3'::text])),
    CONSTRAINT volume_attachments_state_check
        CHECK (state = ANY (ARRAY[
            'attaching'::text,
            'attached'::text,
            'detaching'::text,
            'detached'::text
        ]))
);

CREATE UNIQUE INDEX volume_attachments_single_active_uidx
    ON public.volume_attachments USING btree (volume_id)
    WHERE state = ANY (ARRAY['attaching'::text, 'attached'::text, 'detaching'::text]);

CREATE INDEX volume_attachments_environment_active_idx
    ON public.volume_attachments USING btree (environment_id)
    WHERE state = ANY (ARRAY['attaching'::text, 'attached'::text, 'detaching'::text]);
