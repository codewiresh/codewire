-- Add the $500/month Ultra billing plan and raise Pay as you go / Pro
-- concurrent sandbox limits (#7412, docs/dev/BILLING.md "Plans and monthly
-- allowances").
--
-- billing_plan_definitions:
--   - allow plan_key = 'ultra' alongside ('payg', 'pro', 'max')
--   - insert Ultra ($500/month, $1,250/month included compute, unlimited
--     concurrent sandboxes, up to 16 vCPU / 32 GiB RAM / 200 GiB disk,
--     unlimited team members)
--   - raise payg max_concurrent_sandboxes from 3 to 10
--   - raise pro max_concurrent_sandboxes from 10 to 50
--
-- organizations.pending_plan:
--   - allow 'ultra' in organizations_pending_plan_check so waiting accounts
--     can reserve Ultra during onboarding.
--
-- Compatible: loosens two CHECK constraints, inserts one new plan definition
-- row, and updates two integer limit values in place; no table rewrites and
-- older rows remain valid. Rollback removes the 'ultra' row (if unused),
-- restores payg/pro concurrency limits (3 / 10), and tightens both CHECK
-- constraints back to ('payg', 'pro', 'max').

ALTER TABLE ONLY public.billing_plan_definitions
    DROP CONSTRAINT billing_plan_definitions_plan_key_check,
    ADD CONSTRAINT billing_plan_definitions_plan_key_check
        CHECK (plan_key IN ('payg', 'pro', 'max', 'ultra'));

INSERT INTO public.billing_plan_definitions
    (plan_key, display_name, monthly_price_cents, included_compute_nano_usd,
     max_concurrent_sandboxes, max_vcpu, max_memory_gib, max_disk_gib,
     max_team_members)
VALUES
    ('ultra', 'Ultra', 50000, 1250000000000, NULL, 16, 32, 200, NULL);

UPDATE public.billing_plan_definitions
SET max_concurrent_sandboxes = 10,
    updated_at = now()
WHERE plan_key = 'payg'
  AND max_concurrent_sandboxes = 3;

UPDATE public.billing_plan_definitions
SET max_concurrent_sandboxes = 50,
    updated_at = now()
WHERE plan_key = 'pro'
  AND max_concurrent_sandboxes = 10;

ALTER TABLE ONLY public.organizations
    DROP CONSTRAINT organizations_pending_plan_check,
    ADD CONSTRAINT organizations_pending_plan_check
        CHECK (pending_plan IS NULL OR pending_plan IN ('payg', 'pro', 'max', 'ultra'));
