-- Stored hosted snapshot storage billing.
--
-- 1. billing_rate_cards.snapshot_storage_nano_eur_per_gib_hour: per-rate-card
--    storage rate in nano-euros per GiB-hour for ready hosted_snapshots,
--    initialized at parity with parked_storage_nano_eur_per_gib_hour so
--    existing cards start at exact parity and can be updated independently
--    later via the admin catalog API.
-- 2. hosted_snapshots.credit_drawn_through: per-snapshot metering watermark
--    used by credit metering to draw stored GiB-hour usage without
--    double-charging. Existing ready snapshots are watermarked at migration
--    time so historical storage before this migration is never retroactively
--    billed.
--
-- Compatible: constant defaults on NOT NULL columns and nullable watermark
-- columns rewrite no rows; older binaries ignore the new columns.
--
-- Rollback: drop hosted_snapshots_credit_due_idx, drop
-- hosted_snapshots.credit_drawn_through, drop
-- billing_rate_cards.snapshot_storage_nano_eur_per_gib_hour and its check, and
-- restore billing_rate_cards_unlimited_charges_nothing_check from 0158.

ALTER TABLE ONLY public.billing_rate_cards
    ADD COLUMN snapshot_storage_nano_eur_per_gib_hour bigint DEFAULT 0 NOT NULL;

UPDATE public.billing_rate_cards
SET snapshot_storage_nano_eur_per_gib_hour = parked_storage_nano_eur_per_gib_hour;

ALTER TABLE ONLY public.billing_rate_cards
    ADD CONSTRAINT billing_rate_cards_snapshot_storage_rate_check CHECK (
        snapshot_storage_nano_eur_per_gib_hour >= 0
        AND snapshot_storage_nano_eur_per_gib_hour <= 10000000000
    ),
    DROP CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check,
    ADD CONSTRAINT billing_rate_cards_unlimited_charges_nothing_check CHECK (
        rate_card <> 'unlimited'
        OR (cpu_nano_eur_per_vcpu_hour = 0
            AND gvisor_cpu_nano_eur_per_vcpu_hour = 0
            AND reserved_cpu_nano_eur_per_vcpu_hour = 0
            AND confidential_cpu_nano_eur_per_vcpu_hour = 0
            AND memory_nano_eur_per_gib_hour = 0
            AND disk_nano_eur_per_gib_hour = 0
            AND parked_storage_nano_eur_per_gib_hour = 0
            AND cache_storage_nano_eur_per_gib_hour = 0
            AND snapshot_storage_nano_eur_per_gib_hour = 0)
    );

ALTER TABLE ONLY public.hosted_snapshots
    ADD COLUMN credit_drawn_through timestamp with time zone;

UPDATE public.hosted_snapshots
SET credit_drawn_through = now()
WHERE state = 'ready'
  AND credit_drawn_through IS NULL;

CREATE INDEX hosted_snapshots_credit_due_idx
    ON public.hosted_snapshots USING btree (org_id)
    WHERE state = 'ready' AND size_bytes > 0;
