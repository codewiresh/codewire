-- Per-organization metered usage discount and retirement of the global
-- `discounted` rate card.
--
-- 1. organizations.usage_discount_bps: per-organization discount on metered
--    usage rates in basis points (0..=10000; 3000 = 30% off). Default 0.
-- 2. Migrate any organization currently assigned to the retired `discounted`
--    rate card onto `regular` with usage_discount_bps = 5000 (50% off),
--    preserving its effective unit-hour rates.
-- 3. Drop billing_credit_ledger_rate_card_fkey so immutable historical ledger
--    rows that recorded `rate_card = 'discounted'` remain intact, then delete
--    the `discounted` row from billing_rate_cards and restrict rate cards to
--    `regular` and `unlimited`.
--
-- Compatible: adding usage_discount_bps with constant default 0 rewrites no
-- rows; historical ledger rows stay untouched; organizations on `discounted`
-- move atomically to `regular` + 5000 bps.
--
-- Rollback: widen billing_rate_cards_rate_card_check back to
-- ('regular', 'discounted', 'unlimited'), re-seed the `discounted` row at 50%
-- of `regular`, restore billing_credit_ledger_rate_card_fkey, and drop
-- organizations.usage_discount_bps (which drops its check constraint).

ALTER TABLE ONLY public.organizations
    ADD COLUMN usage_discount_bps integer DEFAULT 0 NOT NULL;

ALTER TABLE ONLY public.organizations
    ADD CONSTRAINT organizations_usage_discount_bps_check
        CHECK (usage_discount_bps BETWEEN 0 AND 10000) NOT VALID;

ALTER TABLE ONLY public.organizations
    VALIDATE CONSTRAINT organizations_usage_discount_bps_check;

UPDATE public.organizations
SET rate_card = 'regular',
    usage_discount_bps = 5000,
    updated_at = now()
WHERE rate_card = 'discounted';

ALTER TABLE ONLY public.billing_credit_ledger
    DROP CONSTRAINT billing_credit_ledger_rate_card_fkey;

DELETE FROM public.billing_rate_cards
WHERE rate_card = 'discounted';

ALTER TABLE ONLY public.billing_rate_cards
    DROP CONSTRAINT billing_rate_cards_rate_card_check,
    ADD CONSTRAINT billing_rate_cards_rate_card_check
        CHECK (rate_card IN ('regular', 'unlimited')) NOT VALID;

ALTER TABLE ONLY public.billing_rate_cards
    VALIDATE CONSTRAINT billing_rate_cards_rate_card_check;
