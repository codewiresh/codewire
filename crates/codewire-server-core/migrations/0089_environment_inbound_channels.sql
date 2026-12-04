-- Per-Sandbox opt-in inbound channels, durable thread-to-agent mappings,
-- and webhook event deduplication for Assistant channels (#6875).

CREATE TABLE environment_inbound_channels (
    environment_id TEXT PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    agent TEXT NOT NULL DEFAULT 'claude' CHECK (agent IN ('claude', 'codex', 'agy')),
    wake_on_event BOOLEAN NOT NULL DEFAULT TRUE,
    gmail_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    gmail_filter TEXT NOT NULL DEFAULT '',
    slack_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    slack_channel_ids TEXT[] NOT NULL DEFAULT '{}',
    messaging_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    messaging_allowed_senders TEXT[] NOT NULL DEFAULT '{}',
    messaging_webhook_id TEXT UNIQUE,
    messaging_webhook_secret_ciphertext TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_env_inbound_channels_org_enabled
    ON environment_inbound_channels (organization_id)
    WHERE enabled = TRUE;

CREATE INDEX idx_env_inbound_channels_messaging_webhook
    ON environment_inbound_channels (messaging_webhook_id)
    WHERE messaging_webhook_id IS NOT NULL;

CREATE TABLE environment_channel_threads (
    environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK (channel IN ('gmail', 'slack', 'messaging')),
    thread_key TEXT NOT NULL,
    agent_session_id TEXT NOT NULL,
    driver_id TEXT NOT NULL DEFAULT '',
    launch_generation BIGINT NOT NULL DEFAULT 0,
    last_message_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (environment_id, channel, thread_key)
);

CREATE TABLE environment_channel_events (
    provider TEXT NOT NULL CHECK (provider IN ('gmail', 'slack', 'messaging')),
    event_id TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, event_id)
);
