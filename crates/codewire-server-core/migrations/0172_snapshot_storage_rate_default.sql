-- Default stored hosted snapshot storage rate to $0.08/GiB-month (Fly.io
-- volume snapshot pricing parity, 730 hours/month -> 109,589 nano-USD/GiB-hr).
--
-- 1. billing_rate_cards.snapshot_storage_nano_eur_per_gib_hour: updates the
--    Regular card from its initial 0 default to 109589 ($0.08/GiB-month at
--    730 hours/month) while preserving any explicit non-zero administrator
--    override. Unlimited stays 0.
-- 2. hosted_snapshots.credit_drawn_through: watermarks any ready snapshot
--    still lacking a watermark to now() so pre-existing snapshots are never
--    retroactively billed when the non-zero rate takes effect.
--
-- Compatible: data-only migration with no schema changes; older binaries keep
-- working and draw at the updated rate card value.
--
-- Rollback: reset Regular's snapshot_storage_nano_eur_per_gib_hour back to 0
-- when it is still 109589.

UPDATE public.billing_rate_cards
SET snapshot_storage_nano_eur_per_gib_hour = 109589,
    updated_at = now()
WHERE rate_card = 'regular'
  AND snapshot_storage_nano_eur_per_gib_hour = 0;

UPDATE public.hosted_snapshots
SET credit_drawn_through = now()
WHERE state = 'ready'
  AND credit_drawn_through IS NULL;
