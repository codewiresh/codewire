-- Track a short-lived committed claim lease on billing_top_ups so paying a
-- pending top-up does not hold a database transaction/connection open across
-- Stripe HTTP calls (preventing self-deadlock on small billing connection pools).
--
-- Compatible: purely additive nullable columns with a pair check constraint.
-- Rollback:
--   ALTER TABLE ONLY public.billing_top_ups
--       DROP CONSTRAINT billing_top_ups_claim_pair_check,
--       DROP COLUMN claim_expires_at,
--       DROP COLUMN claim_token;

ALTER TABLE ONLY public.billing_top_ups
    ADD COLUMN claim_token text,
    ADD COLUMN claim_expires_at timestamp with time zone,
    ADD CONSTRAINT billing_top_ups_claim_pair_check CHECK (
        (claim_token IS NULL AND claim_expires_at IS NULL)
        OR (claim_token IS NOT NULL AND claim_token <> '' AND claim_expires_at IS NOT NULL)
    );
