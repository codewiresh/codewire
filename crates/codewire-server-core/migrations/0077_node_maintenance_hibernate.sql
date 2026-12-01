-- Node-maintenance hibernate runs and user notification outbox
-- (docs/dev/SANDBOX-SLEEP.md, "Node maintenance hibernate and auto-resume").
--
-- Widens environments.hibernate_reason to allow 'maintenance', adds
-- node_maintenance_runs and node_maintenance_sandboxes to track which
-- Sandboxes were hibernated by a specific maintenance window (so post-reboot
-- resume wakes only those, never user- or idle-hibernated Sandboxes), and
-- adds node_maintenance_emails for codewire-idp's transactional email worker
-- to deliver pre- and post-maintenance notices.
--
-- Rollback drops node_maintenance_emails, node_maintenance_sandboxes,
-- node_maintenance_runs, and restores environments_hibernate_reason_check to
-- ('idle', 'user').
ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_hibernate_reason_check,
    ADD CONSTRAINT environments_hibernate_reason_check
        CHECK (hibernate_reason IS NULL OR hibernate_reason IN ('idle', 'user', 'maintenance'));

CREATE TABLE public.node_maintenance_runs (
    id uuid NOT NULL,
    node_name text NOT NULL,
    state text NOT NULL DEFAULT 'preparing',
    estimated_minutes integer NOT NULL DEFAULT 5,
    started_by text NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    completed_at timestamp with time zone,
    CONSTRAINT node_maintenance_runs_pkey PRIMARY KEY (id),
    CONSTRAINT node_maintenance_runs_node_name_check CHECK (btrim(node_name) <> ''),
    CONSTRAINT node_maintenance_runs_state_check
        CHECK (state IN ('preparing', 'ready', 'resuming', 'completed', 'cancelled')),
    CONSTRAINT node_maintenance_runs_estimated_minutes_check
        CHECK (estimated_minutes BETWEEN 1 AND 1440)
);

CREATE INDEX idx_node_maintenance_runs_node_active
    ON public.node_maintenance_runs (node_name, created_at DESC)
    WHERE state IN ('preparing', 'ready', 'resuming');

CREATE TABLE public.node_maintenance_sandboxes (
    run_id uuid NOT NULL REFERENCES public.node_maintenance_runs(id) ON DELETE CASCADE,
    environment_id text NOT NULL REFERENCES public.environments(id) ON DELETE CASCADE,
    org_id text NOT NULL,
    environment_name text NOT NULL,
    owner_email text NOT NULL DEFAULT '',
    runtime_profile text NOT NULL,
    action text NOT NULL,
    phase text NOT NULL DEFAULT 'pending',
    pre_notified_at timestamp with time zone,
    post_notified_at timestamp with time zone,
    error_message text,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT node_maintenance_sandboxes_pkey PRIMARY KEY (run_id, environment_id),
    CONSTRAINT node_maintenance_sandboxes_action_check
        CHECK (action IN ('hibernate', 'unsupported')),
    CONSTRAINT node_maintenance_sandboxes_phase_check
        CHECK (phase IN ('pending', 'hibernating', 'hibernated', 'resuming', 'resumed', 'fallback', 'failed'))
);

CREATE TABLE public.node_maintenance_emails (
    id uuid NOT NULL,
    run_id uuid NOT NULL REFERENCES public.node_maintenance_runs(id) ON DELETE CASCADE,
    environment_id text NOT NULL,
    recipient_email text NOT NULL,
    kind text NOT NULL,
    environment_name text NOT NULL,
    estimated_minutes integer NOT NULL DEFAULT 5,
    fallback_reason text,
    status text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamp with time zone NOT NULL DEFAULT now(),
    claimed_until timestamp with time zone,
    last_error text,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    sent_at timestamp with time zone,
    CONSTRAINT node_maintenance_emails_pkey PRIMARY KEY (id),
    CONSTRAINT node_maintenance_emails_kind_check
        CHECK (kind IN ('starting', 'resumed', 'fallback')),
    CONSTRAINT node_maintenance_emails_status_check
        CHECK (status IN ('pending', 'sending', 'sent', 'failed')),
    CONSTRAINT node_maintenance_emails_recipient_check
        CHECK (btrim(recipient_email) <> ''),
    CONSTRAINT node_maintenance_emails_attempts_check
        CHECK (attempts >= 0)
);

CREATE INDEX idx_node_maintenance_emails_due
    ON public.node_maintenance_emails (next_attempt_at)
    WHERE status IN ('pending', 'sending');
