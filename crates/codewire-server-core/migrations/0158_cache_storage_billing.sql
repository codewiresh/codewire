-- Codewire Cache Slice 3 GiB-hour overage billing (#7880).
--
-- 1. billing_plan_definitions.included_cache_storage_gib: included base cache
--    storage quota per self-serve cloud plan (GiB), with $0 egress:
--      - payg:   10 GiB
--      - pro:    25 GiB
--      - max:    50 GiB
--      - ultra: 100 GiB
-- 2. billing_rate_cards.cache_storage_nano_eur_per_gib_hour: per-rate-card
--    overage rate in nano-euros per GiB-hour of active stored cache above the
--    organization's included plan quota (Regular: 100000, Discounted: 50000,
--    Unlimited: 0; capped at 10000000000 like all other unit-hour rates).
-- 3. cache_storage_billing_watermarks: per-organization sampling watermark for
--    periodic active-byte sampling from codewire-cache-db into
--    billing_credit_ledger, preventing double-charging across restarts and
--    leader failovers.
--
-- Compatible: constant defaults on NOT NULL columns rewrite no rows, the new
-- watermark table is ignored by older binaries, and existing rate-card rows
-- satisfy the updated constraints.
--
-- Rollback: drop cache_storage_billing_watermarks, drop
-- billing_plan_definitions.included_cache_storage_gib and its check, drop
-- billing_rate_cards.cache_storage_nano_eur_per_gib_hour and its check, and
-- restore billing_rate_cards_unlimited_charges_nothing_check from 0133.

ALTER TABLE ONLY public.billing_plan_definitions
    ADD COLUMN included_cache_storage_gib integer DEFAULT 10 NOT NULL,
    ADD CONSTRAINT billing_plan_definitions_cache_storage_check CHECK (
        included_cache_storage_gib >= 0
    );

UPDATE public.billing_plan_definitions
SET included_cache_storage_gib = 10,
    updated_at = now()
WHERE plan_key = 'payg';

UPDATE public.billing_plan_definitions
SET included_cache_storage_gib = 25,
    updated_at = now()
WHERE plan_key = 'pro';

UPDATE public.billing_plan_definitions
SET included_cache_storage_gib = 50,
    updated_at = now()
WHERE plan_key = 'max';

UPDATE public.billing_plan_definitions
SET included_cache_storage_gib = 100,
    updated_at = now()
WHERE plan_key = 'ultra';

ALTER TABLE ONLY public.billing_rate_cards
    ADD COLUMN cache_storage_nano_eur_per_gib_hour bigint DEFAULT 0 NOT NULL;

UPDATE public.billing_rate_cards
SET cache_storage_nano_eur_per_gib_hour = 100000,
    updated_at = now()
WHERE rate_card = 'regular';

UPDATE public.billing_rate_cards
SET cache_storage_nano_eur_per_gib_hour = 50000,
    updated_at = now()
WHERE rate_card = 'discounted';

ALTER TABLE ONLY public.billing_rate_cards
    ADD CONSTRAINT billing_rate_cards_cache_storage_rate_check CHECK (
        cache_storage_nano_eur_per_gib_hour >= 0
        AND cache_storage_nano_eur_per_gib_hour <= 10000000000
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
            AND cache_storage_nano_eur_per_gib_hour = 0)
    );

CREATE TABLE public.cache_storage_billing_watermarks (
    organization_id text NOT NULL,
    last_sampled_at timestamp with time zone NOT NULL,
    last_active_bytes bigint DEFAULT 0 NOT NULL,
    last_included_bytes bigint DEFAULT 0 NOT NULL,
    last_overage_bytes bigint DEFAULT 0 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT cache_storage_billing_watermarks_pkey PRIMARY KEY (organization_id),
    CONSTRAINT cache_storage_billing_watermarks_org_fkey
        FOREIGN KEY (organization_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT cache_storage_billing_watermarks_bytes_nonneg CHECK (
        last_active_bytes >= 0
        AND last_included_bytes >= 0
        AND last_overage_bytes >= 0
    )
);
