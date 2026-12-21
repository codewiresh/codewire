-- Dedicated codewire-cache-db data-plane index schema (codewire#7879).
-- Strictly separate from the shared control-plane codewire-db database.

CREATE TABLE cache_objects (
    org_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    protocol TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    blob_key TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    artifact_tag TEXT,
    artifact_duration_ms BIGINT CHECK (artifact_duration_ms IS NULL OR artifact_duration_ms >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_accessed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    PRIMARY KEY (org_id, scope, protocol, cache_key)
);

CREATE INDEX cache_objects_org_idx
    ON cache_objects (org_id);

CREATE INDEX cache_objects_org_lru_idx
    ON cache_objects (org_id, scope, last_accessed_at);

CREATE INDEX cache_objects_expires_at_idx
    ON cache_objects (expires_at)
    WHERE expires_at IS NOT NULL;

CREATE INDEX cache_objects_blob_key_idx
    ON cache_objects (blob_key);

CREATE TABLE cache_blob_deletions (
    id BIGSERIAL PRIMARY KEY,
    org_id TEXT NOT NULL,
    blob_key TEXT NOT NULL UNIQUE,
    size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    reason TEXT NOT NULL,
    enqueued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error TEXT
);

CREATE INDEX cache_blob_deletions_ready_idx
    ON cache_blob_deletions (next_attempt_at, id);
