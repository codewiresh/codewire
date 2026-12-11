-- Per-plan sandbox create and start rate limits (#7536).
--
-- Adds max_creates_per_minute, max_creates_per_hour, and max_starts_per_minute
-- to billing_plan_definitions so orchestration reads each plan's rate limits
-- directly from PostgreSQL alongside its concurrency and VM shape caps:
--   - payg:   20/min creates,    200/hr creates,  20/min starts
--   - pro:   120/min creates,  1,200/hr creates, 120/min starts
--   - max:   360/min creates,  4,500/hr creates, 360/min starts
--   - ultra: 720/min creates, 15,000/hr creates, 720/min starts
--
-- Compatible: constant positive defaults on NOT NULL columns, no table rewrite
-- on Postgres 11+, ignored by older binaries. Rollback drops the check
-- constraint and the three columns.

ALTER TABLE ONLY public.billing_plan_definitions
    ADD COLUMN max_creates_per_minute integer DEFAULT 20 NOT NULL,
    ADD COLUMN max_creates_per_hour integer DEFAULT 200 NOT NULL,
    ADD COLUMN max_starts_per_minute integer DEFAULT 20 NOT NULL,
    ADD CONSTRAINT billing_plan_definitions_rate_limits_check CHECK (
        max_creates_per_minute > 0
        AND max_creates_per_hour > 0
        AND max_starts_per_minute > 0
    );

UPDATE public.billing_plan_definitions
SET max_creates_per_minute = 20,
    max_creates_per_hour = 200,
    max_starts_per_minute = 20,
    updated_at = now()
WHERE plan_key = 'payg';

UPDATE public.billing_plan_definitions
SET max_creates_per_minute = 120,
    max_creates_per_hour = 1200,
    max_starts_per_minute = 120,
    updated_at = now()
WHERE plan_key = 'pro';

UPDATE public.billing_plan_definitions
SET max_creates_per_minute = 360,
    max_creates_per_hour = 4500,
    max_starts_per_minute = 360,
    updated_at = now()
WHERE plan_key = 'max';

UPDATE public.billing_plan_definitions
SET max_creates_per_minute = 720,
    max_creates_per_hour = 15000,
    max_starts_per_minute = 720,
    updated_at = now()
WHERE plan_key = 'ultra';
