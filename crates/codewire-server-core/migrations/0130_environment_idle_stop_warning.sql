-- Idle stop pre-warning (#6109): record the projected idle-stop deadline once
-- a running cloud Sandbox enters its pre-stop warning window so the dashboard
-- can show a warning banner and the worker warns attached sessions once per
-- idle stretch.
--
-- Compatible: purely additive nullable column (metadata-only in PG 11+).
-- Older binaries ignore the column; new binaries treat NULL as no active
-- warning. Rollback is forward only (docs/dev/DATABASE-MIGRATIONS.md); once
-- no binary references idle_stop_at, the column can be dropped cleanly:
--   ALTER TABLE public.environments DROP COLUMN IF EXISTS idle_stop_at;
ALTER TABLE ONLY public.environments
    ADD COLUMN IF NOT EXISTS idle_stop_at timestamp with time zone;
