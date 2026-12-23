-- Direct organization suspension (kill-switch) and stored suspension reason.
--
-- Migration 0027 already added `organizations.suspended_at`, `suspended_by`,
-- and `suspended_for`, with `organizations_suspended_for_check` requiring
-- `suspended_for` whenever `suspended_at` was set (because originally only
-- account suspension marked organizations).
--
-- Direct organization suspension sets `suspended_at`, `suspended_by`, and
-- `suspended_reason` without suspending a user account (`suspended_for IS NULL`),
-- so this migration:
-- 1. Adds nullable `organizations.suspended_reason` with a non-empty bounded
--    check when set (only allowed when `suspended_at IS NOT NULL`).
-- 2. Relaxes `organizations_suspended_for_check` so `suspended_for` only
--    implies `suspended_at IS NOT NULL`, allowing direct organization
--    suspensions where `suspended_for IS NULL`.
--
-- Compatible: new nullable column and relaxed check; older binaries ignore
-- `suspended_reason` and continue to enforce `suspended_at IS NOT NULL`.
-- Rollback: clear any direct suspensions (`suspended_for IS NULL`), drop
-- `suspended_reason`, and restore the original `organizations_suspended_for_check`.

ALTER TABLE public.organizations
    ADD COLUMN suspended_reason text;

ALTER TABLE public.organizations
    ADD CONSTRAINT organizations_suspended_reason_check
        CHECK (
            suspended_reason IS NULL
            OR (
                suspended_at IS NOT NULL
                AND btrim(suspended_reason) <> ''
                AND char_length(suspended_reason) <= 2000
            )
        ) NOT VALID;

ALTER TABLE public.organizations
    VALIDATE CONSTRAINT organizations_suspended_reason_check;

ALTER TABLE public.organizations
    DROP CONSTRAINT organizations_suspended_for_check;

ALTER TABLE public.organizations
    ADD CONSTRAINT organizations_suspended_for_check
        CHECK (suspended_for IS NULL OR suspended_at IS NOT NULL) NOT VALID;

ALTER TABLE public.organizations
    VALIDATE CONSTRAINT organizations_suspended_for_check;
