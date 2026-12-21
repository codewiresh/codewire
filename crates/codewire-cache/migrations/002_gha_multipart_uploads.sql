-- GitHub Actions Cache API v2 multipart upload sessions and prefix-key lookup
-- index for codewire-cache-db (codewire#7879).

CREATE INDEX cache_objects_prefix_lookup_idx
    ON cache_objects (org_id, scope, protocol, cache_key text_pattern_ops, created_at DESC);

CREATE TABLE gha_upload_sessions (
    entry_id BIGSERIAL PRIMARY KEY,
    session_id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    version TEXT NOT NULL,
    blob_key TEXT NOT NULL UNIQUE,
    s3_upload_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'uploaded', 'finalized', 'aborted')),
    total_size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (total_size_bytes >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX gha_upload_sessions_lookup_idx
    ON gha_upload_sessions (org_id, scope, cache_key, version, status, entry_id DESC);

CREATE INDEX gha_upload_sessions_expires_idx
    ON gha_upload_sessions (expires_at)
    WHERE status IN ('open', 'uploaded');

CREATE TABLE gha_upload_blocks (
    session_id TEXT NOT NULL REFERENCES gha_upload_sessions(session_id) ON DELETE CASCADE,
    block_id TEXT NOT NULL,
    part_number INTEGER NOT NULL CHECK (part_number >= 1 AND part_number <= 10000),
    etag TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, block_id),
    UNIQUE (session_id, part_number)
);
