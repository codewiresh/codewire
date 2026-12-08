-- Default the sign-up compute credit to $20 (2000 cents) when still at the
-- initial off (0) value, and track single-grant eligibility durably per user
-- account on users.signup_credit_granted_at so repeat or delete+recreate
-- organization creation cannot farm free credit (#7411).
ALTER TABLE public.users
    ADD COLUMN signup_credit_granted_at TIMESTAMPTZ;

UPDATE public.users u
SET signup_credit_granted_at = g.first_granted_at
FROM (
    SELECT o.created_by AS user_id, MIN(l.created_at) AS first_granted_at
    FROM public.billing_credit_ledger l
    JOIN public.organizations o ON o.id = l.organization_id
    WHERE l.entry_kind = 'grant'
      AND l.idempotency_key = 'signup_credit'
      AND o.created_by IS NOT NULL
    GROUP BY o.created_by
) g
WHERE u.id = g.user_id
  AND u.signup_credit_granted_at IS NULL;

UPDATE public.billing_catalog_settings
SET int_value = 2000
WHERE setting_key = 'signup_credit_cents'
  AND int_value = 0;
