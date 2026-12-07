-- Hosted `standard` per-Sandbox VM checkpoints, in-place restore operations,
-- and ephemeral live-fork captures (#6819; docs/journeys/snapshots-and-forks.md
-- `ckpt-cloud-save`, `ckpt-cloud-restore`, `fork-cloud-live`).
--
-- Separation from `hosted_snapshots`:
-- - `environment_checkpoints`: per-Sandbox save points (up to 10/Sandbox,
--   unique name per Sandbox, auto-deleted on Sandbox destroy, strictly in-place
--   undo). Kept out of `hosted_snapshots` so older `ListSnapshots` replicas
--   never expose Checkpoints on `/snapshots/` and per-Sandbox names never
--   collide with `(org_id, created_by, name)`. Non-cascading FKs on `org_id`
--   and `environment_id` force explicit CSI `cw-ckpt-*` VolumeSnapshot cleanup
--   before row/environment/organization deletion.
-- - `environment_restore_operations`: durable staged-incarnation restore state
--   for `CheckpointService.RestoreCheckpoint`, fencing at most one active
--   restore per Sandbox and blocking `DeleteCheckpoint` while active without
--   blocking deletion of old checkpoints once completed.
-- - `environment_fork_captures`: ephemeral internal live-fork captures
--   (`cw-fork-*`) for `EnvironmentService.ForkEnvironment`, never listed on
--   `/snapshots/` and cleaned up immediately after the forked PVC binds.
--
-- Compatible: purely additive tables and indexes; older binaries ignore them.
-- Rollback is forward only (docs/dev/DATABASE-MIGRATIONS.md); reverting the
-- code keeps this migration file in history and ignores the new tables. The
-- migration test proves the three tables can be dropped cleanly to restore the
-- exact pre-0099 schema fingerprint.

CREATE TABLE public.environment_checkpoints (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    org_id text NOT NULL,
    environment_id text NOT NULL,
    created_by text NOT NULL,
    name text NOT NULL,
    state text DEFAULT 'capturing'::text NOT NULL,
    failure_code text,
    size_bytes bigint,
    live_checkpoint_record jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT environment_checkpoints_pkey PRIMARY KEY (id),
    CONSTRAINT environment_checkpoints_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id),
    CONSTRAINT environment_checkpoints_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES public.environments(id),
    CONSTRAINT environment_checkpoints_state_check
        CHECK (state = ANY (ARRAY['capturing'::text, 'ready'::text, 'failed'::text, 'deleting'::text])),
    CONSTRAINT environment_checkpoints_name_check
        CHECK (char_length(name) BETWEEN 1 AND 128),
    CONSTRAINT environment_checkpoints_size_check
        CHECK (size_bytes IS NULL OR size_bytes >= 0),
    CONSTRAINT environment_checkpoints_failure_check
        CHECK ((state = 'failed') = (failure_code IS NOT NULL) OR state = 'deleting'),
    CONSTRAINT environment_checkpoints_live_checkpoint_record_check
        CHECK (
            live_checkpoint_record IS NULL
            OR jsonb_typeof(live_checkpoint_record) = 'object'
        )
);

CREATE UNIQUE INDEX environment_checkpoints_env_name_key
    ON public.environment_checkpoints USING btree (environment_id, name);

CREATE INDEX environment_checkpoints_env_created_idx
    ON public.environment_checkpoints USING btree (environment_id, created_at DESC, id);

CREATE INDEX environment_checkpoints_unsettled_idx
    ON public.environment_checkpoints USING btree (updated_at)
    WHERE (state = ANY (ARRAY['capturing'::text, 'deleting'::text]));

CREATE TABLE public.environment_restore_operations (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    environment_id text NOT NULL,
    org_id text NOT NULL,
    checkpoint_id text NOT NULL,
    requested_by text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    previous_state text NOT NULL,
    allow_cold_fallback boolean DEFAULT false NOT NULL,
    restored_live boolean,
    fallback_reason text,
    operation_generation bigint NOT NULL,
    previous_backend jsonb,
    staged_claim_name text,
    staged_pvc_name text,
    error_code text,
    error_message text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT environment_restore_operations_pkey PRIMARY KEY (id),
    CONSTRAINT environment_restore_operations_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT environment_restore_operations_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT environment_restore_operations_state_check
        CHECK (
            state = ANY (
                ARRAY[
                    'pending'::text,
                    'stopping'::text,
                    'staging'::text,
                    'restoring'::text,
                    'succeeded'::text,
                    'failed'::text
                ]
            )
        ),
    CONSTRAINT environment_restore_operations_previous_state_check
        CHECK (previous_state = ANY (ARRAY['running'::text, 'stopped'::text])),
    CONSTRAINT environment_restore_operations_generation_check
        CHECK (operation_generation >= 1),
    CONSTRAINT environment_restore_operations_previous_backend_check
        CHECK (
            previous_backend IS NULL
            OR jsonb_typeof(previous_backend) = 'object'
        )
);

CREATE UNIQUE INDEX environment_restore_operations_active_env_uidx
    ON public.environment_restore_operations USING btree (environment_id)
    WHERE (state = ANY (ARRAY['pending'::text, 'stopping'::text, 'staging'::text, 'restoring'::text]));

CREATE INDEX environment_restore_operations_active_ckpt_idx
    ON public.environment_restore_operations USING btree (checkpoint_id)
    WHERE (state = ANY (ARRAY['pending'::text, 'stopping'::text, 'staging'::text, 'restoring'::text]));

CREATE INDEX environment_restore_operations_env_created_idx
    ON public.environment_restore_operations USING btree (environment_id, created_at DESC, id);

CREATE TABLE public.environment_fork_captures (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    org_id text NOT NULL,
    source_environment_id text NOT NULL,
    target_environment_id text,
    created_by text NOT NULL,
    state text DEFAULT 'capturing'::text NOT NULL,
    live_checkpoint_record jsonb,
    failure_code text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT environment_fork_captures_pkey PRIMARY KEY (id),
    CONSTRAINT environment_fork_captures_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id),
    CONSTRAINT environment_fork_captures_state_check
        CHECK (state = ANY (ARRAY['capturing'::text, 'ready'::text, 'deleting'::text, 'failed'::text])),
    CONSTRAINT environment_fork_captures_failure_check
        CHECK ((state = 'failed') = (failure_code IS NOT NULL) OR state = 'deleting'),
    CONSTRAINT environment_fork_captures_live_checkpoint_record_check
        CHECK (
            live_checkpoint_record IS NULL
            OR jsonb_typeof(live_checkpoint_record) = 'object'
        )
);

CREATE INDEX environment_fork_captures_unsettled_idx
    ON public.environment_fork_captures USING btree (updated_at)
    WHERE (state = ANY (ARRAY['capturing'::text, 'ready'::text, 'deleting'::text]));

CREATE INDEX environment_fork_captures_org_idx
    ON public.environment_fork_captures USING btree (org_id, state);
