-- Persist authorized init-data digest per confidential environment and
-- cryptographically verified per-Pod Trustee EAR attestation evidence so
-- `cw report` and the dashboard Trust report reflect real hardware attestation
-- instead of static placeholders (#76, #2321).

ALTER TABLE confidential_storage_keys
    ADD COLUMN IF NOT EXISTS init_data_sha256 TEXT;

CREATE TABLE IF NOT EXISTS confidential_pod_attestations (
    pod_uid TEXT PRIMARY KEY,
    environment_id TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    operation_generation BIGINT NOT NULL,
    attested_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    tee TEXT NOT NULL,
    report_version INTEGER NOT NULL,
    vmpl INTEGER NOT NULL,
    sig_algo INTEGER NOT NULL,
    cpuid_family INTEGER,
    cpuid_model INTEGER,
    cpuid_stepping INTEGER,
    firmware_current TEXT NOT NULL,
    firmware_committed TEXT NOT NULL,
    reported_tcb JSONB NOT NULL,
    policy_debug_allowed BOOLEAN NOT NULL,
    policy_migrate_ma BOOLEAN NOT NULL,
    policy_smt_allowed BOOLEAN NOT NULL,
    policy_single_socket BOOLEAN NOT NULL,
    policy_abi_major INTEGER NOT NULL,
    policy_abi_minor INTEGER NOT NULL,
    platform_smt_enabled BOOLEAN NOT NULL,
    platform_tsme_enabled BOOLEAN NOT NULL,
    ear_status TEXT NOT NULL,
    ear_policy_id TEXT NOT NULL,
    ear_trustworthiness JSONB NOT NULL,
    trust_root_tier TEXT NOT NULL,
    provenance JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_confidential_pod_attestations_env_verified
    ON confidential_pod_attestations (environment_id, verified_at DESC);
