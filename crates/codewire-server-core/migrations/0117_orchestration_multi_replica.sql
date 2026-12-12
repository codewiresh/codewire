-- Shared multi-replica state for codewire-orchestration.
--
-- 1. `terminal_ticket_redemptions`: single-use browser terminal WebSocket
--    ticket nonces (#2505 L3) shared across orchestration replicas so a
--    30-second ticket cannot be replayed against a second Pod.
CREATE TABLE IF NOT EXISTS terminal_ticket_redemptions (
    nonce_digest BYTEA PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_terminal_ticket_redemptions_expires_at
    ON terminal_ticket_redemptions (expires_at);

-- 2. `orchestration_leader`: active leader Pod's internal TLS endpoint,
--    published when acquiring the orchestration advisory lock so standby
--    replicas can transparently forward leader-only credential-relay RPCs
--    (`FrontDoorSession`, `SignInterceptionLeaves`).
CREATE TABLE IF NOT EXISTS orchestration_leader (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    pod_ip TEXT NOT NULL,
    internal_port INTEGER NOT NULL CHECK (internal_port BETWEEN 1 AND 65535),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
