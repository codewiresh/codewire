-- Durable NVMe Postgres transactional orchestration jobs queue (D3B, #8840).
--
-- Replaces Temporal Server workflow scheduling on migrated hot and background
-- paths with an atomic transactional outbox (`INSERT` + `pg_notify` in one
-- Postgres transaction), `FOR UPDATE SKIP LOCKED` lease claiming, explicit
-- persisted step state machines, and level-triggered reconciliation.
--
-- Compatible: purely additive new table and indexes; no existing table is
-- altered and older binaries ignore this table.
--
-- Rollback:
--   DROP TABLE IF EXISTS public.orchestration_jobs;

CREATE TABLE public.orchestration_jobs (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    kind text NOT NULL,
    subject_id text NOT NULL,
    environment_id text,
    generation bigint DEFAULT 0 NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    step text NOT NULL,
    payload_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    checkpoint_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    run_after timestamp with time zone DEFAULT now() NOT NULL,
    lease_owner text,
    lease_expires_at timestamp with time zone,
    attempts integer DEFAULT 0 NOT NULL,
    max_attempts integer DEFAULT 10 NOT NULL,
    last_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT orchestration_jobs_pkey PRIMARY KEY (id),
    CONSTRAINT orchestration_jobs_kind_check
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
            'sev_snp_boot'::text
        ])),
    CONSTRAINT orchestration_jobs_subject_id_check
        CHECK (char_length(subject_id) BETWEEN 1 AND 256),
    CONSTRAINT orchestration_jobs_generation_check
        CHECK (generation >= 0),
    CONSTRAINT orchestration_jobs_state_check
        CHECK (state = ANY (ARRAY[
            'pending'::text,
            'running'::text,
            'completed'::text,
            'failed'::text,
            'cancelled'::text
        ])),
    CONSTRAINT orchestration_jobs_step_check
        CHECK (char_length(step) BETWEEN 1 AND 64),
    CONSTRAINT orchestration_jobs_attempts_check
        CHECK (attempts >= 0),
    CONSTRAINT orchestration_jobs_max_attempts_check
        CHECK (max_attempts > 0)
);

CREATE UNIQUE INDEX orchestration_jobs_active_subject_uidx
    ON public.orchestration_jobs USING btree (kind, subject_id)
    WHERE state = ANY (ARRAY['pending'::text, 'running'::text]);

CREATE INDEX orchestration_jobs_claimable_idx
    ON public.orchestration_jobs USING btree (run_after, created_at)
    WHERE state = ANY (ARRAY['pending'::text, 'running'::text]);

CREATE INDEX orchestration_jobs_environment_created_idx
    ON public.orchestration_jobs USING btree (environment_id, created_at DESC)
    WHERE environment_id IS NOT NULL;

CREATE INDEX orchestration_jobs_state_updated_idx
    ON public.orchestration_jobs USING btree (state, updated_at DESC);
