-- Managed sandbox browser sessions (codewire#7566).
--
-- Dedicated table referencing `environments(id)` so `BrowserSessionService`
-- never relies on user-writable `environments.labels` (`labels.rs`), preserves
-- explicit `end_reason` across manual destroy vs TTL eviction, and isolates
-- browser sessions from dev workspaces in `ListBrowserSessions` and
-- `DestroyBrowserSession`.

CREATE TABLE browser_sessions (
    environment_id TEXT PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    headless BOOLEAN NOT NULL DEFAULT TRUE,
    viewport_width INTEGER NOT NULL DEFAULT 1280,
    viewport_height INTEGER NOT NULL DEFAULT 720,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at TIMESTAMPTZ,
    end_reason TEXT CHECK (
        end_reason IS NULL
        OR end_reason IN ('destroyed', 'timed_out', 'failed')
    )
);

CREATE INDEX idx_browser_sessions_org_created
    ON browser_sessions (org_id, created_at DESC);
