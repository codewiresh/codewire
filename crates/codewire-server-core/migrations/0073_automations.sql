-- Organization-gated scheduled Sandbox automations and run history (#6750).
CREATE TABLE automations (
    id TEXT PRIMARY KEY DEFAULT (gen_random_uuid())::text,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    action_agent TEXT,
    action_input TEXT NOT NULL,
    preset_id TEXT REFERENCES environment_presets(id) ON DELETE SET NULL,
    project_spec JSONB NOT NULL DEFAULT '{}'::jsonb,
    cadence TEXT NOT NULL,
    weekday SMALLINT,
    local_time TEXT NOT NULL,
    timezone TEXT NOT NULL,
    paused BOOLEAN NOT NULL DEFAULT FALSE,
    next_run_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT automations_id_org_unique UNIQUE (id, org_id),
    CONSTRAINT automations_name_length_check CHECK (char_length(btrim(name)) BETWEEN 1 AND 100),
    CONSTRAINT automations_action_kind_check CHECK (action_kind IN ('command', 'agent_prompt')),
    CONSTRAINT automations_action_agent_check CHECK (
        (action_kind = 'command' AND action_agent IS NULL)
        OR (
            action_kind = 'agent_prompt'
            AND action_agent IS NOT NULL
            AND char_length(btrim(action_agent)) BETWEEN 1 AND 64
        )
    ),
    CONSTRAINT automations_action_input_length_check CHECK (
        char_length(btrim(action_input)) BETWEEN 1 AND 65536
    ),
    CONSTRAINT automations_project_spec_object_check CHECK (jsonb_typeof(project_spec) = 'object'),
    CONSTRAINT automations_cadence_check CHECK (cadence IN ('daily', 'weekly')),
    CONSTRAINT automations_weekday_check CHECK (
        (cadence = 'daily' AND weekday IS NULL)
        OR (cadence = 'weekly' AND weekday IS NOT NULL AND weekday BETWEEN 0 AND 6)
    ),
    CONSTRAINT automations_local_time_format_check CHECK (
        local_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'
    ),
    CONSTRAINT automations_timezone_length_check CHECK (
        char_length(btrim(timezone)) BETWEEN 1 AND 128
    ),
    CONSTRAINT automations_paused_next_run_check CHECK (NOT paused OR next_run_at IS NULL)
);

CREATE INDEX idx_automations_org_created
    ON automations (org_id, created_at DESC, id);

CREATE INDEX idx_automations_org_owner
    ON automations (org_id, owner_user_id);

CREATE INDEX idx_automations_due
    ON automations (next_run_at)
    WHERE NOT paused AND next_run_at IS NOT NULL;

CREATE TABLE automation_runs (
    id TEXT PRIMARY KEY DEFAULT (gen_random_uuid())::text,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    automation_id TEXT NOT NULL,
    owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    trigger_kind TEXT NOT NULL,
    occurrence_key TEXT,
    status TEXT NOT NULL,
    environment_id TEXT REFERENCES environments(id) ON DELETE SET NULL,
    output TEXT NOT NULL DEFAULT '',
    error_code TEXT,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT automation_runs_automation_org_fkey
        FOREIGN KEY (automation_id, org_id)
        REFERENCES automations (id, org_id)
        ON DELETE CASCADE,
    CONSTRAINT automation_runs_occurrence_unique UNIQUE (automation_id, occurrence_key),
    CONSTRAINT automation_runs_trigger_kind_check CHECK (trigger_kind IN ('manual', 'scheduled')),
    CONSTRAINT automation_runs_occurrence_key_check CHECK (
        occurrence_key IS NULL OR char_length(btrim(occurrence_key)) BETWEEN 1 AND 128
    ),
    CONSTRAINT automation_runs_status_check CHECK (
        status IN ('pending', 'starting', 'running', 'succeeded', 'failed')
    )
);

CREATE INDEX idx_automation_runs_org_automation
    ON automation_runs (org_id, automation_id, started_at DESC, id);

CREATE INDEX idx_automation_runs_org_id
    ON automation_runs (org_id, id);
