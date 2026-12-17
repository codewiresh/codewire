-- Per-VM Reserved (1:1) CPU opt-in and per-tier vCPU pricing (#7982).
--
-- 1. environments.dedicated_cpu: when true (or organizations.dedicated_cpu is
--    true), the sandbox reserves 1:1 host CPU on shared-by-default clusters
--    and starts cold rather than claiming a shared warm-pool member.
-- 2. environment_usage_billing_tiers: allow runtime_tier = 'reserved' alongside
--    'standard', 'confidential', and 'gvisor'.
-- 3. billing_rate_cards: store explicit per-tier vCPU rates
--    (gvisor_cpu_nano_eur_per_vcpu_hour, reserved_cpu_nano_eur_per_vcpu_hour,
--    confidential_cpu_nano_eur_per_vcpu_hour) and update Regular and Discounted
--    cards to the per-tier pricing schedule ($0.005 gVisor, $0.010 Shared VM,
--    $0.035 Reserved VM, $0.055 Confidential VM vCPU/hr; $0.005 RAM GB/hr;
--    $0.0001 Disk GB/hr on Regular; 50% on Discounted; $0 on Unlimited).
--
-- Compatible: adding columns with constant defaults rewrites no rows, widening
-- the runtime_tier check keeps existing rows valid, and older binaries that do
-- not read the new columns keep working.
--
-- Rollback: drop environments.dedicated_cpu, drop the three new rate-card
-- columns (which drops their checks), restore the previous unlimited check,
-- and restore the three-value runtime_tier check after removing any 'reserved'
-- rows.

ALTER TABLE ONLY public.environments
    ADD COLUMN dedicated_cpu boolean DEFAULT false NOT NULL;

ALTER TABLE ONLY public.environment_usage_billing_tiers
    DROP CONSTRAINT environment_usage_billing_tiers_runtime_tier_check,
    ADD CONSTRAINT environment_usage_billing_tiers_runtime_tier_check CHECK (
        runtime_tier = ANY (ARRAY['standard'::text, 'reserved'::text, 'confidential'::text, 'gvisor'::text])
    );

ALTER TABLE ONLY public.billing_rate_cards
    ADD COLUMN gvisor_cpu_nano_eur_per_vcpu_hour bigint DEFAULT 0 NOT NULL,
    ADD COLUMN reserved_cpu_nano_eur_per_vcpu_hour bigint DEFAULT 0 NOT NULL,
    ADD COLUMN confidential_cpu_nano_eur_per_vcpu_hour bigint DEFAULT 0 NOT NULL;

UPDATE public.billing_rate_cards
SET cpu_nano_eur_per_vcpu_hour = 10000000,
    gvisor_cpu_nano_eur_per_vcpu_hour = 5000000,
    reserved_cpu_nano_eur_per_vcpu_hour = 35000000,
    confidential_cpu_nano_eur_per_vcpu_hour = 55000000,
    memory_nano_eur_per_gib_hour = 5000000,
    disk_nano_eur_per_gib_hour = 100000,
    updated_at = now()
WHERE rate_card = 'regular';

UPDATE public.billing_rate_cards
SET cpu_nano_eur_per_vcpu_hour = 5000000,
    gvisor_cpu_nano_eur_per_vcpu_hour = 2500000,
    reserved_cpu_nano_eur_per_vcpu_hour = 17500000,
    confidential_cpu_nano_eur_per_vcpu_hour = 27500000,
    memory_nano_eur_per_gib_hour = 2500000,
    disk_nano_eur_per_gib_hour = 50000,
    updated_at = now()
WHERE rate_card = 'discounted';

ALTER TABLE ONLY public.billing_rate_cards
    ADD CONSTRAINT billing_rate_cards_tier_cpu_rates_check CHECK (
        gvisor_cpu_nano_eur_per_vcpu_hour >= 0
        AND gvisor_cpu_nano_eur_per_vcpu_hour <= 10000000000
        AND reserved_cpu_nano_eur_per_vcpu_hour >= 0
        AND reserved_cpu_nano_eur_per_vcpu_hour <= 10000000000
        AND confidential_cpu_nano_eur_per_vcpu_hour >= 0
        AND confidential_cpu_nano_eur_per_vcpu_hour <= 10000000000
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
            AND parked_storage_nano_eur_per_gib_hour = 0)
    );
