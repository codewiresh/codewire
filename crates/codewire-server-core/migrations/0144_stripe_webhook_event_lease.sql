-- Track a crash-safe processing/completed lease on stripe_webhook_events so a
-- pod crash, OOM, or database failover mid-processing does not permanently
-- drop a paid webhook and answer Stripe retries with 200 OK.
--
-- Compatible: purely additive columns with a default of 'completed' for
-- existing rows and a CHECK constraint enforcing the lease invariant.
-- Rollback:
--   ALTER TABLE ONLY public.stripe_webhook_events
--       DROP CONSTRAINT stripe_webhook_events_lease_check,
--       DROP COLUMN claim_expires_at,
--       DROP COLUMN claim_token,
--       DROP COLUMN status;

ALTER TABLE ONLY public.stripe_webhook_events
    ADD COLUMN status text NOT NULL DEFAULT 'completed',
    ADD COLUMN claim_token text,
    ADD COLUMN claim_expires_at timestamp with time zone,
    ADD CONSTRAINT stripe_webhook_events_lease_check CHECK (
        (status = 'completed' AND claim_token IS NULL AND claim_expires_at IS NULL)
        OR (
            status = 'processing'
            AND claim_token IS NOT NULL
            AND claim_token <> ''
            AND claim_expires_at IS NOT NULL
        )
    );
