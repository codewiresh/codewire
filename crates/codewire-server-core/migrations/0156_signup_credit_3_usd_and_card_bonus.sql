-- Lower the default sign-up credit from $20 (2000 cents) to $3 (300 cents)
-- when still at the uncustomized 2000 default, add the $20 (2000 cents)
-- card-added bonus credit setting, and track card-bonus eligibility once per
-- user account (users.card_credit_granted_at) and per physical card
-- (SHA-256 hash of Stripe PaymentMethod.card.fingerprint) (#8386).
UPDATE public.billing_catalog_settings
SET int_value = 300,
    updated_at = NOW()
WHERE setting_key = 'signup_credit_cents'
  AND int_value = 2000;

INSERT INTO public.billing_catalog_settings (setting_key, int_value)
VALUES ('card_added_credit_cents', 2000)
ON CONFLICT (setting_key) DO NOTHING;

ALTER TABLE public.users
    ADD COLUMN card_credit_granted_at TIMESTAMPTZ;

CREATE TABLE public.billing_card_credit_fingerprints (
    fingerprint_sha256 TEXT NOT NULL,
    user_id TEXT NOT NULL,
    organization_id TEXT,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT billing_card_credit_fingerprints_pkey PRIMARY KEY (fingerprint_sha256),
    CONSTRAINT billing_card_credit_fingerprints_sha256_check
        CHECK (fingerprint_sha256 ~ '^[0-9a-f]{64}$')
);
