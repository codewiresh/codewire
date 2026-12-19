-- Durable state for local-to-cloud environment archive imports
-- (docs/journeys/local-vm-export.md). Tracks resumable part upload progress,
-- verified archive bounds, creator ownership, and idle expiry for held
-- destination Sandboxes.
--
-- Compatible: purely additive table with ON DELETE CASCADE on environments
-- and organizations; existing readers and writers do not touch it.
-- Rollback:
--   DROP TABLE IF EXISTS public.environment_imports;

CREATE TABLE public.environment_imports (
    environment_id text PRIMARY KEY REFERENCES public.environments(id) ON DELETE CASCADE,
    org_id text NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    created_by text NOT NULL,
    state text NOT NULL CHECK (
        state IN ('provisioning', 'uploading', 'hydrating', 'completed', 'failed', 'aborted')
    ),
    archive_sha256 text NOT NULL CHECK (archive_sha256 ~ '^[0-9a-f]{64}$'),
    compressed_bytes bigint NOT NULL CHECK (compressed_bytes > 0),
    uncompressed_bytes bigint NOT NULL CHECK (uncompressed_bytes > 0),
    received_bytes bigint NOT NULL DEFAULT 0 CHECK (
        received_bytes >= 0 AND received_bytes <= compressed_bytes
    ),
    entry_count integer NOT NULL CHECK (entry_count >= 0 AND entry_count <= 500000),
    include_home boolean NOT NULL DEFAULT false,
    source_arch text NOT NULL DEFAULT '',
    failure_code text,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    expires_at timestamp with time zone NOT NULL
);

CREATE INDEX idx_environment_imports_org_state
    ON public.environment_imports (org_id, state);

CREATE INDEX idx_environment_imports_active_expiry
    ON public.environment_imports (expires_at)
    WHERE state IN ('provisioning', 'uploading', 'hydrating');
