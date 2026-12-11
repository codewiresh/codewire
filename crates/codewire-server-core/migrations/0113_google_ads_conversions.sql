-- Store first-party Google Ads click identifiers (gclid, gbraid, wbraid) captured
-- on public landing pages and attached to an account at sign-up, and track
-- server-side Google Ads conversion uploads deduplicated by Stripe invoice ID.
--
-- Compatible: adding two new tables leaves all existing tables and queries
-- unchanged; older code that does not read or write them keeps working.
--
-- Rollback: drop google_ads_conversions and user_ad_clicks to restore the 0112
-- schema fingerprint.

CREATE TABLE public.user_ad_clicks (
    user_id text NOT NULL PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
    click_kind text NOT NULL,
    click_id text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT user_ad_clicks_click_kind_check CHECK (click_kind IN ('gclid', 'gbraid', 'wbraid')),
    CONSTRAINT user_ad_clicks_click_id_check CHECK (char_length(click_id) BETWEEN 1 AND 256)
);

CREATE TABLE public.google_ads_conversions (
    stripe_invoice_id text NOT NULL PRIMARY KEY,
    organization_id text NOT NULL,
    click_kind text NOT NULL,
    click_id text NOT NULL,
    amount_cents bigint NOT NULL,
    currency text NOT NULL,
    status text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text,
    sent_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT google_ads_conversions_click_kind_check CHECK (click_kind IN ('gclid', 'gbraid', 'wbraid')),
    CONSTRAINT google_ads_conversions_status_check CHECK (status IN ('pending', 'sent', 'failed')),
    CONSTRAINT google_ads_conversions_amount_cents_check CHECK (amount_cents > 0)
);
