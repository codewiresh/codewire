-- Account-suspension Sandbox stop member-email outbox (#6107): one row per
-- Sandbox stopped due to an administrator's account suspension, written by
-- orchestration's lifecycle service and sent by codewire-idp, which holds the
-- transactional-email credentials.
--
-- A row names only its organization, Sandbox, and stop time. It holds no copy
-- of any name, email address, or internal suspension reason: idp reads the
-- organization's current name, slug, Sandbox name, and current enabled
-- affected members when it sends, so removed or disabled accounts are never
-- emailed and internal admin notes are never exposed.
--
-- Pending rows for one organization are claimed together under a lock on the
-- organization row (FOR UPDATE SKIP LOCKED), after a short coalesce delay so
-- simultaneous stops from one suspension share one email per affected member.
-- Each claimed row carries a 60-second lease (claimed_until) and an
-- incremented attempts count that fences its outcome. Failed sends retry after
-- a delay up to the attempt bound; unconfigured mail, deleting organizations,
-- or organizations with no enabled affected members mark rows skipped.
--
-- Deleting the organization or the Sandbox deletes its rows.
--
-- Compatible: the table is new and older code reads nothing from it; older
-- orchestration writes no row and no email is sent. Rollback drops the table:
-- environments are unaffected and unsent suspension notices are discarded.

CREATE TABLE public.sandbox_suspension_notices (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    org_id text NOT NULL,
    environment_id text NOT NULL,
    stopped_at timestamp with time zone NOT NULL,
    status text DEFAULT 'pending' NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    claimed_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone,
    CONSTRAINT sandbox_suspension_notices_pkey PRIMARY KEY (id),
    CONSTRAINT sandbox_suspension_notices_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT sandbox_suspension_notices_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT sandbox_suspension_notices_status_check
        CHECK (status IN ('pending', 'sent', 'failed', 'skipped')),
    CONSTRAINT sandbox_suspension_notices_attempts_check CHECK (attempts >= 0),
    CONSTRAINT sandbox_suspension_notices_last_error_check
        CHECK (char_length(last_error) BETWEEN 1 AND 200),
    CONSTRAINT sandbox_suspension_notices_sent_at_check
        CHECK ((status = 'sent') = (sent_at IS NOT NULL)),
    CONSTRAINT sandbox_suspension_notices_claim_check
        CHECK (status = 'pending' OR claimed_until IS NULL)
);

CREATE INDEX sandbox_suspension_notices_due_idx
    ON public.sandbox_suspension_notices (org_id, next_attempt_at)
    WHERE status = 'pending';
