-- Unplanned Sandbox restart owner-email outbox (#5997): one row per recorded
-- unplanned restart, written by orchestration's lifecycle service and sent by
-- codewire-idp, which holds the transactional-email credentials.
--
-- A row names only its organization, Sandbox, cause and restart time. It holds
-- no copy of any name or email address: idp reads the organization's current
-- name, slug, Sandbox name and enabled owners when it sends, so removed or
-- disabled owners are never emailed.
--
-- Pending rows for one organization are claimed together under a lock on the
-- organization row (FOR UPDATE SKIP LOCKED), after a short coalesce delay and
-- bounded by a 10-minute per-organization batching window so simultaneous
-- restarts or restart loops share one email. Each claimed row carries a
-- 60-second lease (claimed_until) and an incremented attempts count that
-- fences its outcome. Failed sends retry after a delay up to the attempt
-- bound; unconfigured mail, deleting organizations or organizations with no
-- enabled owners mark rows skipped.
--
-- Deleting the organization or the Sandbox deletes its rows.
--
-- Compatible: the table is new and older code reads nothing from it; older
-- orchestration writes no row and no email is sent. Rollback drops the table:
-- environments are unaffected and unsent restart notices are discarded.

CREATE TABLE public.sandbox_restart_notices (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    org_id text NOT NULL,
    environment_id text NOT NULL,
    cause text NOT NULL,
    restarted_at timestamp with time zone NOT NULL,
    status text DEFAULT 'pending' NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    claimed_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone,
    CONSTRAINT sandbox_restart_notices_pkey PRIMARY KEY (id),
    CONSTRAINT sandbox_restart_notices_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT sandbox_restart_notices_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT sandbox_restart_notices_cause_check
        CHECK (cause IN ('pod_failed', 'runtime_replaced', 'node_lost', 'configuration_changed')),
    CONSTRAINT sandbox_restart_notices_status_check
        CHECK (status IN ('pending', 'sent', 'failed', 'skipped')),
    CONSTRAINT sandbox_restart_notices_attempts_check CHECK (attempts >= 0),
    CONSTRAINT sandbox_restart_notices_last_error_check
        CHECK (char_length(last_error) BETWEEN 1 AND 200),
    CONSTRAINT sandbox_restart_notices_sent_at_check
        CHECK ((status = 'sent') = (sent_at IS NOT NULL)),
    CONSTRAINT sandbox_restart_notices_claim_check
        CHECK (status = 'pending' OR claimed_until IS NULL)
);

CREATE INDEX sandbox_restart_notices_due_idx
    ON public.sandbox_restart_notices (org_id, next_attempt_at)
    WHERE status = 'pending';

CREATE INDEX sandbox_restart_notices_org_sent_idx
    ON public.sandbox_restart_notices (org_id, sent_at DESC)
    WHERE status = 'sent';
