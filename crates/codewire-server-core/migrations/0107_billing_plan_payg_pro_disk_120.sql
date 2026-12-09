-- Raise Pay as you go and Pro per-sandbox disk limit from 100 GiB to 120 GiB
-- so default cloud Sandbox creates (2 vCPU / 8 GiB RAM / 120 GiB disk, matching
-- the warm-pool shape) succeed on every plan without hitting plan_vm_size_exceeded.
--
-- Compatible: updates two integer limit values in place (only when still at 100,
-- preserving any higher explicit value); no table rewrites and older rows remain
-- valid. Rollback restores max_disk_gib = 100 for payg and pro.

UPDATE public.billing_plan_definitions
SET max_disk_gib = 120,
    updated_at = now()
WHERE plan_key IN ('payg', 'pro')
  AND max_disk_gib = 100;
