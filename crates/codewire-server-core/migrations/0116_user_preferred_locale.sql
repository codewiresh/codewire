-- Cross-device UI locale preference on user accounts.
--
-- Nullable so existing and new accounts follow browser Accept-Language (or
-- the `codewire_locale` cookie) until the user explicitly chooses a language.

ALTER TABLE public.users
    ADD COLUMN preferred_locale TEXT CHECK (
        preferred_locale IS NULL
        OR preferred_locale IN ('en', 'ja', 'zh-CN')
    );
